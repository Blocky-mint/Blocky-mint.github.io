// netosint.go - Concurrent passive network OSINT (Linux Mint & Android Termux)
// Build: go build -ldflags="-s -w" -o netosint netosint.go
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
	"sort"
	"strings"
	"sync"
	"time"
)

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

func (c *client) getJSON(ctx context.Context, rawURL string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "netosint/1.1")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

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
	_ = c.ripe(ctx, "network-info", url.Values{"resource": {resource}}, &res)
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
	rec := ipRecord{IP: ip}
	if names, err := c.dns.LookupAddr(ctx, ip); err == nil {
		for _, n := range names {
			rec.PTRs = append(rec.PTRs, strings.TrimSuffix(n, "."))
		}
	}
	var idb internetDB
	if err := c.getJSON(ctx, "https://internetdb.shodan.io/"+ip, &idb); err == nil {
		rec.Shodan = &idb
	} else if !errors.Is(err, errNotFound) {
		fmt.Fprintf(os.Stderr, "shodan %s: %v\n", ip, err)
	}
	if includeBGP {
		rec.Prefix, rec.ASNs = c.netInfo(ctx, ip)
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
		if err := c.ripe(ctx, "rpki-validation", url.Values{"resource": {asn}, "prefix": {cidr}}, &r); err == nil {
			rpki["AS"+asn] = r.Data.Status
		}
	}
	var hist struct {
		Data struct {
			ByOrigin []struct {
				Origin string `json:"origin"`
			} `json:"by_origin"`
		} `json:"data"`
	}
	_ = c.ripe(ctx, "routing-history", url.Values{"resource": {cidr}}, &hist)
	var origins []string
	for _, o := range hist.Data.ByOrigin {
		origins = append(origins, o.Origin)
	}
	return map[string]any{"cidr": cidr, "routed_prefix": pfx, "asns": asns, "rpki": rpki, "historical_origins": origins}
}

func (c *client) inspectASN(ctx context.Context, asn string) map[string]any {
	num := strings.TrimPrefix(strings.ToUpper(asn), "AS")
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
	_ = c.ripe(ctx, "as-overview", url.Values{"resource": {"AS" + num}}, &ov)
	_ = c.ripe(ctx, "announced-prefixes", url.Values{"resource": {"AS" + num}}, &pf)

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
	_ = c.getJSON(ctx, "https://api.peeringdb.com/api/net?asn="+url.QueryEscape(num), &pdb)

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
		sort.Strings(ctNames)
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

func expandCIDR(cidr string) ([]string, error) {
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, err
	}
	pfx = pfx.Masked()
	isV4Range := pfx.Addr().Is4() && pfx.Bits() < 31

	var ips []string
	for addr := pfx.Addr(); addr.IsValid() && pfx.Contains(addr); addr = addr.Next() {
		if isV4Range && (addr == pfx.Addr() || !pfx.Contains(addr.Next())) {
			continue
		}
		ips = append(ips, addr.String())
	}
	return ips, nil
}

func runStream(ctx context.Context, c *client, ips []string, workers int, includeBGP, skipEmpty bool) {
	jobs := make(chan string, len(ips))
	var wg sync.WaitGroup
	var mu sync.Mutex
	enc := json.NewEncoder(os.Stdout)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				rec := c.inspectIP(ctx, ip, includeBGP)
				if skipEmpty && len(rec.PTRs) == 0 && rec.Shodan == nil {
					continue
				}
				mu.Lock()
				_ = enc.Encode(rec)
				mu.Unlock()
			}
		}()
	}
	for _, ip := range ips {
		jobs <- ip
	}
	close(jobs)
	wg.Wait()
}

func main() {
	ipFlag := flag.String("ip", "", "Single IPv4/IPv6 address")
	cidrFlag := flag.String("cidr", "", "CIDR block: emits prefix BGP/RPKI/history + host sweep")
	asnFlag := flag.String("asn", "", "ASN: RIPEstat overview/prefixes + PeeringDB")
	domFlag := flag.String("domain", "", "Domain: DNS + RDAP (.id aware) + crt.sh")
	workers := flag.Int("j", 8, "Concurrent workers")
	noBGP := flag.Bool("nobgp", false, "Skip per-IP RIPEstat lookups on stdin stream")
	allFlag := flag.Bool("all", false, "Emit empty hosts during CIDR sweeps")
	flag.Parse()

	ctx := context.Background()
	c := newClient()
	enc := json.NewEncoder(os.Stdout)

	switch {
	case *ipFlag != "":
		if _, err := netip.ParseAddr(*ipFlag); err != nil {
			fmt.Fprintf(os.Stderr, "invalid ip: %v\n", err)
			os.Exit(1)
		}
		_ = enc.Encode(c.inspectIP(ctx, *ipFlag, true))
	case *cidrFlag != "":
		ips, err := expandCIDR(*cidrFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid cidr: %v\n", err)
			os.Exit(1)
		}
		_ = enc.Encode(c.inspectPrefixMeta(ctx, *cidrFlag))
		runStream(ctx, c, ips, *workers, false, !*allFlag)
	case *asnFlag != "":
		_ = enc.Encode(c.inspectASN(ctx, *asnFlag))
	case *domFlag != "":
		_ = enc.Encode(c.inspectDomain(ctx, *domFlag))
	default:
		var ips []string
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			s := strings.TrimSpace(sc.Text())
			if _, err := netip.ParseAddr(s); err == nil {
				ips = append(ips, s)
			}
		}
		if len(ips) == 0 {
			flag.Usage()
			os.Exit(2)
		}
		runStream(ctx, c, ips, *workers, !*noBGP, false)
	}
}
