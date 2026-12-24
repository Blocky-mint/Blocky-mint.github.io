package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const maxStreams = 256

type outputJSON struct {
	Success           bool    `json:"success"`
	RemoteAddr        string  `json:"remote_addr,omitempty"`
	ALPN              string  `json:"alpn,omitempty"`
	SupportsDatagrams bool    `json:"supports_datagrams,omitempty"`
	Insecure          bool    `json:"insecure,omitempty"`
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

func isBlockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return !ip.IsValid() ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

func validateTargetHost(ctx context.Context, host string, allowPrivate bool) (string, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return "", errors.New("empty host")
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		unmapped := ip.Unmap()
		if !allowPrivate && isBlockedIP(unmapped) {
			return "", fmt.Errorf("blocked private or reserved IP %s (use -allow-private to override)", unmapped)
		}
		return unmapped.String(), nil
	}

	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", fmt.Errorf("dns lookup failed: %w", err)
	}
	if len(ips) == 0 {
		return "", errors.New("dns returned no addresses")
	}

	chosen := ips[0].Unmap()
	for _, ip := range ips {
		unmapped := ip.Unmap()
		if !allowPrivate && isBlockedIP(unmapped) {
			return "", fmt.Errorf("host %s resolves to blocked IP %s (use -allow-private to override)", host, unmapped)
		}
		if !chosen.Is4() && unmapped.Is4() {
			chosen = unmapped
		}
	}
	return chosen.String(), nil
}

func runQUIC(args []string) (outputJSON, int) {
	fs := flag.NewFlagSet("quic", flag.ExitOnError)
	host := fs.String("host", "cloudflare.com", "target host")
	port := fs.Int("port", 443, "target UDP port")
	timeout := fs.Duration("timeout", 3*time.Second, "timeout")
	insecure := fs.Bool("insecure", false, "skip TLS verification")
	allowPrivate := fs.Bool("allow-private", false, "allow dialing private or local IPs")
	_ = fs.Parse(args)

	if *port <= 0 || *port > 65535 {
		return outputJSON{Success: false, Error: "-port must be 1..65535"}, 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	resolvedIP, err := validateTargetHost(ctx, *host, *allowPrivate)
	if err != nil {
		return outputJSON{Success: false, Error: err.Error()}, 2
	}

	cleanHost := strings.Trim(strings.TrimSpace(*host), "[]")
	tlsConf := &tls.Config{
		ServerName:         cleanHost,
		NextProtos:         []string{http3.NextProtoH3},
		InsecureSkipVerify: *insecure,
	}
	quicConf := &quic.Config{EnableDatagrams: true}

	t0 := time.Now()
	conn, err := quic.DialAddr(ctx, net.JoinHostPort(resolvedIP, strconv.Itoa(*port)), tlsConf, quicConf)
	if err != nil {
		return outputJSON{Success: false, Insecure: *insecure, Error: err.Error()}, 1
	}
	elapsed := float64(time.Since(t0).Microseconds()) / 1000.0
	st := conn.ConnectionState()
	remote := conn.RemoteAddr().String()
	_ = conn.CloseWithError(0, "probe complete")

	return outputJSON{
		Success:           true,
		RemoteAddr:        remote,
		ALPN:              st.TLS.NegotiatedProtocol,
		SupportsDatagrams: st.SupportsDatagrams.Remote,
		Insecure:          *insecure,
		HandshakeMS:       elapsed,
	}, 0
}

func runMux(args []string) (outputJSON, int) {
	fs := flag.NewFlagSet("mux", flag.ExitOnError)
	targetURL := fs.String("url", "https://cloudflare.com", "target HTTPS URL")
	streams := fs.Int("streams", 16, "concurrent HTTP/3 streams on single QUIC conn (1..256)")
	timeout := fs.Duration("timeout", 6*time.Second, "timeout")
	pad := fs.Bool("pad", false, "include 48-72B random X-Pad header")
	insecure := fs.Bool("insecure", false, "skip TLS verification")
	allowPrivate := fs.Bool("allow-private", false, "allow dialing private or local IPs")
	_ = fs.Parse(args)

	if *streams <= 0 || *streams > maxStreams {
		return outputJSON{Success: false, Error: fmt.Sprintf("-streams must be between 1 and %d", maxStreams)}, 2
	}

	u, err := url.Parse(*targetURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return outputJSON{Success: false, Error: "-url must be a valid https:// URL"}, 2
	}

	valCtx, valCancel := context.WithTimeout(context.Background(), *timeout)
	defer valCancel()

	if _, err := validateTargetHost(valCtx, u.Hostname(), *allowPrivate); err != nil {
		return outputJSON{Success: false, Error: err.Error()}, 2
	}

	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			NextProtos:         []string{http3.NextProtoH3},
			InsecureSkipVerify: *insecure,
		},
		QUICConfig: &quic.Config{EnableDatagrams: true},
	}
	defer func() { _ = tr.Close() }()

	client := &http.Client{
		Transport: tr,
		Timeout:   *timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	makeReq := func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodHead, *targetURL, nil)
		if err != nil {
			return nil, err
		}
		if *pad {
			n := 48 + rand.IntN(25)
			req.Header.Set("X-Pad", strings.Repeat("p", n))
		}
		return req, nil
	}

	tWarm := time.Now()
	wReq, err := makeReq()
	if err != nil {
		return outputJSON{Success: false, Insecure: *insecure, Error: err.Error()}, 2
	}
	wRsp, err := client.Do(wReq)
	if err != nil {
		return outputJSON{Success: false, Insecure: *insecure, Error: err.Error()}, 1
	}
	_, _ = io.Copy(io.Discard, wRsp.Body)
	_ = wRsp.Body.Close()
	warmMS := float64(time.Since(tWarm).Microseconds()) / 1000.0

	var okCount atomic.Int64
	var firstErr string
	var errOnce sync.Once
	recordErr := func(err error) {
		if err != nil {
			errOnce.Do(func() { firstErr = err.Error() })
		}
	}

	var wg sync.WaitGroup
	tBurst := time.Now()
	for range *streams {
		wg.Go(func() {
			r, err := makeReq()
			if err != nil {
				recordErr(err)
				return
			}
			rsp, err := client.Do(r)
			if err != nil {
				recordErr(err)
				return
			}
			_, _ = io.Copy(io.Discard, rsp.Body)
			_ = rsp.Body.Close()
			if rsp.StatusCode > 0 {
				okCount.Add(1)
			}
		})
	}
	wg.Wait()
	burstMS := float64(time.Since(tBurst).Microseconds()) / 1000.0

	ok := okCount.Load()
	code := 0
	errMsg := ""
	if ok == 0 {
		code = 1
		errMsg = firstErr
	}
	return outputJSON{
		Success:   ok > 0,
		Insecure:  *insecure,
		WarmMS:    warmMS,
		BurstMS:   burstMS,
		Succeeded: ok,
		Error:     errMsg,
	}, code
}

func main() {
	if len(os.Args) < 2 {
		emit(outputJSON{Success: false, Error: "usage: quic_probe <quic|mux> [flags]"}, 2)
	}
	switch os.Args[1] {
	case "quic":
		res, code := runQUIC(os.Args[2:])
		emit(res, code)
	case "mux":
		res, code := runMux(os.Args[2:])
		emit(res, code)
	default:
		emit(outputJSON{Success: false, Error: "unknown subcommand"}, 2)
	}
}
