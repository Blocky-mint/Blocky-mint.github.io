package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type outputJSON struct {
	Success           bool    `json:"success"`
	RemoteAddr        string  `json:"remote_addr,omitempty"`
	ALPN              string  `json:"alpn,omitempty"`
	SupportsDatagrams bool    `json:"supports_datagrams,omitempty"`
	HandshakeMS       float64 `json:"handshake_ms,omitempty"`
	WarmMS            float64 `json:"warm_ms,omitempty"`
	BurstMS           float64 `json:"burst_ms,omitempty"`
	Succeeded         int64   `json:"succeeded,omitempty"`
	Error             string  `json:"error,omitempty"`
}

func emit(v outputJSON, code int) {
	_ = json.NewEncoder(os.Stdout).Encode(v)
	os.Exit(code)
}

func runQUIC(args []string) {
	fs := flag.NewFlagSet("quic", flag.ExitOnError)
	host := fs.String("host", "cloudflare.com", "target host")
	port := fs.Int("port", 443, "target UDP port")
	timeout := fs.Duration("timeout", 3*time.Second, "timeout")
	insecure := fs.Bool("insecure", false, "skip TLS verification")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	tlsConf := &tls.Config{
		ServerName:         *host,
		NextProtos:         []string{http3.NextProtoH3},
		InsecureSkipVerify: *insecure,
	}
	quicConf := &quic.Config{EnableDatagrams: true}

	t0 := time.Now()
	conn, err := quic.DialAddr(ctx, net.JoinHostPort(*host, strconv.Itoa(*port)), tlsConf, quicConf)
	if err != nil {
		emit(outputJSON{Success: false, Error: err.Error()}, 1)
	}
	elapsed := float64(time.Since(t0).Microseconds()) / 1000.0
	st := conn.ConnectionState()
	remote := conn.RemoteAddr().String()
	_ = conn.CloseWithError(0, "probe complete")

	emit(outputJSON{
		Success:           true,
		RemoteAddr:        remote,
		ALPN:              st.TLS.NegotiatedProtocol,
		SupportsDatagrams: st.SupportsDatagrams.Remote,
		HandshakeMS:       elapsed,
	}, 0)
}

func runMux(args []string) {
	fs := flag.NewFlagSet("mux", flag.ExitOnError)
	targetURL := fs.String("url", "https://cloudflare.com", "target HTTPS URL")
	streams := fs.Int("streams", 16, "concurrent HTTP/3 streams on single QUIC conn")
	timeout := fs.Duration("timeout", 6*time.Second, "timeout")
	pad := fs.Bool("pad", false, "include 48-72B random X-Pad header")
	insecure := fs.Bool("insecure", false, "skip TLS verification")
	_ = fs.Parse(args)

	if *streams <= 0 {
		emit(outputJSON{Success: false, Error: "-streams must be > 0"}, 2)
	}

	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			NextProtos:         []string{http3.NextProtoH3},
			InsecureSkipVerify: *insecure,
		},
		QUICConfig: &quic.Config{EnableDatagrams: true},
	}
	defer tr.Close()

	client := &http.Client{Transport: tr, Timeout: *timeout}
	makeReq := func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodHead, *targetURL, nil)
		if err != nil {
			return nil, err
		}
		if *pad {
			n := 48 + rand.Intn(25)
			req.Header.Set("X-Pad", strings.Repeat("p", n))
		}
		return req, nil
	}

	tWarm := time.Now()
	wReq, err := makeReq()
	if err != nil {
		emit(outputJSON{Success: false, Error: err.Error()}, 2)
	}
	wRsp, err := client.Do(wReq)
	if err != nil {
		emit(outputJSON{Success: false, Error: err.Error()}, 1)
	}
	_, _ = io.Copy(io.Discard, wRsp.Body)
	_ = wRsp.Body.Close()
	warmMS := float64(time.Since(tWarm).Microseconds()) / 1000.0

	var okCount atomic.Int64
	var wg sync.WaitGroup
	tBurst := time.Now()
	for i := 0; i < *streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := makeReq()
			if err != nil {
				return
			}
			rsp, err := client.Do(r)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, rsp.Body)
			_ = rsp.Body.Close()
			if rsp.StatusCode > 0 {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	burstMS := float64(time.Since(tBurst).Microseconds()) / 1000.0

	ok := okCount.Load()
	code := 0
	if ok == 0 {
		code = 1
	}
	emit(outputJSON{
		Success:   ok > 0,
		WarmMS:    warmMS,
		BurstMS:   burstMS,
		Succeeded: ok,
	}, code)
}

func main() {
	if len(os.Args) < 2 {
		emit(outputJSON{Success: false, Error: "usage: quic_probe <quic|mux> [flags]"}, 2)
	}
	switch os.Args[1] {
	case "quic":
		runQUIC(os.Args[2:])
	case "mux":
		runMux(os.Args[2:])
	default:
		emit(outputJSON{Success: false, Error: "unknown subcommand"}, 2)
	}
}
