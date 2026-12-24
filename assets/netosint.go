// netosint.go - Concurrent passive network OSINT (Linux & Termux)
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxWorkers = 64

var errNotFound = errors.New("not found")

type client struct {
	http *http.Client
	dns  *net.Resolver
}

// Android lacks /etc/resolv.conf; read net.dns1 or fall back to 1.1.1.1:53.
func newResolver() *net.Resolver {
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		return &net.Resolver{}
	}
	dnsIP := "1.1.1.1"
	if out, err := exec.Command("getprop", "net.dns1").Output(); err == nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			if _, perr := netip.ParseAddr(s); perr == nil {
				dnsIP = s
			}
		}
	}
	addr := net.JoinHostPort(dnsIP, "53")
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network, addr)
		},
	}
}

func newClient() *client {
	return &client{
		http: &http.Client{Timeout: 12 * time.Second},
		dns:  newResolver(),
	}
}

func (c *client) logUnexpected(label string, err error) {
	if err != nil && !errors.Is(err, errNotFound) && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "%s: %v\n", label, err)
	}
}

func (c *client) getJSON(ctx context.Context, rawURL string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "netosint/1.2")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

func (c *client) ripe(ctx context.Context, endpoint string, q url.Values, dst any) error {
	return c.getJSON(ctx, "https://stat.ripe.net/data/"+endpoint+"/data.json?"+q.Encode(), dst)
}

func (c *client) netInfo(ctx context.Context, resource string) (string, []string) {
	var res struct {
		Data struct {
			Prefix string   `json:"prefix"`
			ASNs   []string `json:"asns"`
		} `json:"data"`
	}
	c.logUnexpected("ripe network-info "+resource, c.ripe(ctx, "network-info", url.Values{"resource": {resource}}, &res))
	return res.Data.Prefix, res.Data.ASNs
}

type internetDB struct {
	Ports     []int    `json:"ports,omitempty"`
	Hostnames []string `json:"hostnames,omitempty"`
	CPEs      []string `json:"cpes,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Vulns     []string `json:"vulns,omitempty"`
}

type ipRecord struct {
	IP     string      `json:"ip"`
	Prefix string      `json:"prefix,omitempty"`
	ASNs   []string    `json:"asns,omitempty"`
	PTRs   []string    `json:"ptrs,omitempty"`
	Shodan *internetDB `json:"shodan,omitempty"`
}

func (c *client) inspectIP(ctx context.Context, ip string, includeBGP bool) ipRecord {
	lookupCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	rec := ipRecord{IP: ip}
	if names, err := c.dns.LookupAddr(lookupCtx, ip); err == nil {
		for _, n := range names {
			rec.PTRs = append(rec.PTRs, strings.TrimSuffix(n, "."))
		}
	}
	var idb internetDB
	if err := c.getJSON(lookupCtx, "https://internetdb.shodan.io/"+ip, &idb); err == nil {
		rec.Shodan = &idb
	} else {
		c.logUnexpected("shodan "+ip, err)
	}
	if includeBGP {
		rec.Prefix, rec.ASNs = c.netInfo(lookupCtx, ip)
	}
	return rec
}

func (c *client) inspectPrefixMeta(ctx context.Context, cidr string) map[string]any {
	pfx, asns := c.netInfo(ctx, cidr)
	rpki := make(map[string]string)
	for _, asn := range asns {
		var r struct {
			Data struct {
				Status string `json:"status"`
			} `json:"data"`
		}
		err := c.ripe(ctx, "rpki-validation", url.Values{"resource": {asn}, "prefix": {cidr}}, &r)
		if err == nil {
			rpki["AS"+asn] = r.Data.Status
		} else {
			c.logUnexpected("ripe rpki AS"+asn, err)
		}
	}
	var hist struct {
		Data struct {
			ByOrigin []struct {
				Origin string `json:"origin"`
			} `json:"by_origin"`
		} `json:"data"`
	}
	c.logUnexpected("ripe routing-history "+cidr, c.ripe(ctx, "routing-history", url.Values{"resource": {cidr}}, &hist))
	var origins []string
	for _, o := range hist.Data.ByOrigin {
		origins = append(origins, o.Origin)
	}
	return map[string]any{"cidr": cidr, "routed_prefix": pfx, "asns": asns, "rpki": rpki, "historical_origins": origins}
}

func (c *client) inspectASN(ctx context.Context, num string) map[string]any {
	var ov struct {
		Data struct {
			Holder    string `json:"holder"`
			Announced bool   `json:"announced"`
		} `json:"data"`
	}
	var pf struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	c.logUnexpected("ripe as-overview AS"+num, c.ripe(ctx, "as-overview", url.Values{"resource": {"AS" + num}}, &ov))
	c.logUnexpected("ripe announced-prefixes AS"+num, c.ripe(ctx, "announced-prefixes", url.Values{"resource": {"AS" + num}}, &pf))

	prefixes := make([]string, 0, len(pf.Data.Prefixes))
	for _, p := range pf.Data.Prefixes {
		prefixes = append(prefixes, p.Prefix)
	}

	var pdb struct {
		Data []struct {
			Name        string `json:"name"`
			InfoType    string `json:"info_type"`
			InfoTraffic string `json:"info_traffic"`
			Website     string `json:"website"`
		} `json:"data"`
	}
	c.logUnexpected("peeringdb AS"+num, c.getJSON(ctx, "https://api.peeringdb.com/api/net?asn="+url.QueryEscape(num), &pdb))

	out := map[string]any{
		"asn":       "AS" + num,
		"holder":    ov.Data.Holder,
		"announced": ov.Data.Announced,
		"prefixes":  prefixes,
	}
	if len(pdb.Data) > 0 {
		out["peeringdb"] = pdb.Data[0]
	}
	return out
}

func (c *client) inspectDomain(ctx context.Context, dom string) map[string]any {
	var ns, mx, txt, ctNames []string
	if recs, err := c.dns.LookupNS(ctx, dom); err == nil {
		for _, r := range recs {
			ns = append(ns, strings.TrimSuffix(r.Host, "."))
		}
	}
	if recs, err := c.dns.LookupMX(ctx, dom); err == nil {
		for _, r := range recs {
			mx = append(mx, fmt.Sprintf("%d %s", r.Pref, strings.TrimSuffix(r.Host, ".")))
		}
	}
	if recs, err := c.dns.LookupTXT(ctx, dom); err == nil {
		txt = recs
	}

	rdapURL := "https://rdap.org/domain/" + url.PathEscape(dom)
	if strings.HasSuffix(strings.ToLower(dom), ".id") {
		rdapURL = "https://rdap.pandi.id/rdap/domain/" + url.PathEscape(dom)
	}
	var rdap map[string]any
	rdapStatus := "ok"
	if err := c.getJSON(ctx, rdapURL, &rdap); errors.Is(err, errNotFound) {
		rdapStatus = "not_found"
	} else if err != nil {
		rdapStatus = err.Error()
	}

	var rows []struct {
		NameValue string `json:"name_value"`
	}
	ctErr := ""
	if err := c.getJSON(ctx, "https://crt.sh/?q="+url.QueryEscape("%."+dom)+"&output=json", &rows); err == nil {
		seen := make(map[string]struct{})
		for _, r := range rows {
			for _, line := range strings.Split(r.NameValue, "\n") {
				if s := strings.TrimSpace(line); s != "" {
					seen[s] = struct{}{}
				}
			}
		}
		for s := range seen {
			ctNames = append(ctNames, s)
		}
		slices.Sort(ctNames)
	} else {
		ctErr = err.Error()
	}

	out := map[string]any{
		"domain":      dom,
		"rdap_status": rdapStatus,
		"ns":          ns,
		"mx":          mx,
		"txt":         txt,
		"ct_names":    ctNames,
	}
	if rdap != nil {
		if st, ok := rdap["status"]; ok {
			out["rdap_domain_status"] = st
		}
	}
	if ctErr != "" {
		out["ct_error"] = ctErr
	}
	return out
}

func writeJSON(mu *sync.Mutex, enc *json.Encoder, v any) {
	if mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(os.Stderr, "encode error: %v\n", err)
	}
}

func runStream(ctx context.Context, c *client, workers int, includeBGP, skipEmpty bool, produce func(out chan<- string)) {
	jobs := make(chan string, workers*4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	enc := json.NewEncoder(os.Stdout)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				rec := c.inspectIP(ctx, ip, includeBGP)
				if skipEmpty && len(rec.PTRs) == 0 && rec.Shodan == nil {
					continue
				}
				writeJSON(&mu, enc, rec)
			}
		}()
	}

	produce(jobs)
	close(jobs)
	wg.Wait()
}

func streamCIDR(ctx context.Context, pfx netip.Prefix, maxHosts int, out chan<- string) {
	pfx = pfx.Masked()
	isV4Range := pfx.Addr().Is4() && pfx.Bits() < 31
	sent := 0
	for addr := pfx.Addr(); addr.IsValid() && pfx.Contains(addr); addr = addr.Next() {
		if isV4Range && (addr == pfx.Addr() || !pfx.Contains(addr.Next())) {
			continue
		}
		if maxHosts > 0 && sent >= maxHosts {
			fmt.Fprintf(os.Stderr, "reached -max-hosts=%d limit; stopping CIDR sweep\n", maxHosts)
			return
		}
		select {
		case out <- addr.String():
			sent++
		case <-ctx.Done():
			return
		}
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func main() {
	ipFlag := flag.String("ip", "", "Single IPv4/IPv6 address")
	cidrFlag := flag.String("cidr", "", "CIDR block: emits prefix BGP/RPKI/history + host sweep")
	asnFlag := flag.String("asn", "", "ASN: RIPEstat overview/prefixes + PeeringDB")
	domFlag := flag.String("domain", "", "Domain: DNS + RDAP (.id aware) + crt.sh")
	workers := flag.Int("j", 8, "Concurrent workers (1..64)")
	maxHosts := flag.Int("max-hosts", 4096, "Max hosts per CIDR sweep (0 = unlimited)")
	timeout := flag.Duration("timeout", 2*time.Minute, "Overall operation timeout (0 = no limit)")
	noBGP := flag.Bool("nobgp", false, "Skip per-IP RIPEstat lookups on stdin stream")
	allFlag := flag.Bool("all", false, "Emit empty hosts during CIDR sweeps")
	flag.Parse()

	if *workers <= 0 || *workers > maxWorkers {
		fmt.Fprintf(os.Stderr, "-j must be between 1 and %d\n", maxWorkers)
		os.Exit(2)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ctx := sigCtx
	if *timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(sigCtx, *timeout)
		defer cancel()
	}

	c := newClient()
	enc := json.NewEncoder(os.Stdout)

	switch {
	case *ipFlag != "":
		addr, err := netip.ParseAddr(strings.TrimSpace(*ipFlag))
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid ip: %v\n", err)
			os.Exit(1)
		}
		writeJSON(nil, enc, c.inspectIP(ctx, addr.String(), true))
	case *cidrFlag != "":
		pfx, err := netip.ParsePrefix(strings.TrimSpace(*cidrFlag))
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid cidr: %v\n", err)
			os.Exit(1)
		}
		writeJSON(nil, enc, c.inspectPrefixMeta(ctx, pfx.String()))
		runStream(ctx, c, *workers, false, !*allFlag, func(out chan<- string) {
			streamCIDR(ctx, pfx, *maxHosts, out)
		})
	case *asnFlag != "":
		num := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(*asnFlag)), "AS")
		if !isDigits(num) {
			fmt.Fprintf(os.Stderr, "invalid asn: %q\n", *asnFlag)
			os.Exit(1)
		}
		writeJSON(nil, enc, c.inspectASN(ctx, num))
	case *domFlag != "":
		dom := strings.TrimSpace(*domFlag)
		if dom == "" {
			fmt.Fprintln(os.Stderr, "empty domain")
			os.Exit(1)
		}
		writeJSON(nil, enc, c.inspectDomain(ctx, dom))
	default:
		if fi, err := os.Stdin.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
			flag.Usage()
			os.Exit(2)
		}
		sent := 0
		var scanErr error
		runStream(ctx, c, *workers, !*noBGP, false, func(out chan<- string) {
			sc := bufio.NewScanner(os.Stdin)
			for sc.Scan() {
				s := strings.TrimSpace(sc.Text())
				if addr, err := netip.ParseAddr(s); err == nil {
					select {
					case out <- addr.String():
						sent++
					case <-ctx.Done():
						return
					}
				}
			}
			scanErr = sc.Err()
		})
		if scanErr != nil {
			fmt.Fprintf(os.Stderr, "stdin read error: %v\n", scanErr)
			os.Exit(1)
		}
		if sent == 0 && ctx.Err() == nil {
			flag.Usage()
			os.Exit(2)
		}
	}
}
