package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// labIPGeo holds cached ISP / ASN / GeoIP metadata for a single tester IP.
type labIPGeo struct {
	ISP         string
	ASN         string
	City        string
	Country     string
	CountryCode string
	IsCDN       bool
	resolved    bool
	fetchedAt   time.Time
}

const (
	labGeoCacheMax     = 2048
	labGeoCacheHitTTL  = 24 * time.Hour
	labGeoCacheFailTTL = 5 * time.Minute
)

var (
	labGeoMu      sync.Mutex
	labGeoCache   = map[string]labIPGeo{}
	labGeoPending = map[string]bool{}
	labGeoSem     = make(chan struct{}, 4)

	// Test hook for deterministic unit tests. When nil (production), uses defaultLabGeoLookup.
	labGeoLookupFunc func(context.Context, string) (labIPGeo, error)

	// Official Cloudflare IPv4 & IPv6 edge ranges (https://www.cloudflare.com/ips/).
	cloudflareEdgePrefixes = mustParsePrefixes([]string{
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	})

	// Documentation / test / benchmark ranges that should never trigger outbound GeoIP HTTP calls.
	nonPublicExtraPrefixes = mustParsePrefixes([]string{
		"100.64.0.0/10",   // CGNAT
		"192.0.2.0/24",    // TEST-NET-1
		"198.18.0.0/15",   // Benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"2001:db8::/32",   // IPv6 documentation
	})

	// Well-known Iranian & CDN ASN -> concise, recognizable display names.
	knownLabISPByASN = map[string]string{
		"AS13335":  "Cloudflare CDN Proxy",
		"AS44244":  "Irancell (MTN)",
		"AS197207": "MCI (Hamrah-e-Aval)",
		"AS58224":  "TCI (Mokhaberat)",
		"AS57218":  "Rightel",
		"AS31549":  "Shatel",
		"AS213807": "Shatel",
		"AS56402":  "Shatel Mobile",
		"AS43754":  "Asiatech",
		"AS41689":  "Asiatech",
		"AS16322":  "ParsOnline",
		"AS50810":  "MobinNet",
		"AS39501":  "HiWEB",
		"AS49100":  "Pishgaman",
		"AS205647": "Zitel",
		"AS25184":  "Afranet",
		"AS42337":  "Respina",
		"AS48159":  "TIC",
		"AS12880":  "ITC / DCI",
		"AS61173":  "Sabanet",
	}
)

func mustParsePrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// canonicalLabIP returns the canonical string representation of an IP address
// (stripping brackets/zones/whitespace) or the trimmed string if not a literal IP.
func canonicalLabIP(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "[]")
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return s
}

// isCloudflareEdgeIP reports whether ip falls inside Cloudflare's published edge ranges.
func isCloudflareEdgeIP(ip string) bool {
	addr, err := netip.ParseAddr(canonicalLabIP(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range cloudflareEdgePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// isPublicLookupIP reports whether ip is a globally routable public IP suitable for GeoIP lookup.
func isPublicLookupIP(ip string) bool {
	addr, err := netip.ParseAddr(canonicalLabIP(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range nonPublicExtraPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// normalizeLabISPName maps known ASNs to concise ISP names and cleans up noisy
// ALL-CAPS corporate suffixes on global ISPs.
func normalizeLabISPName(asn, rawISP, rawOrg string) string {
	asnKey := strings.ToUpper(strings.TrimSpace(asn))
	if asnKey != "" && !strings.HasPrefix(asnKey, "AS") {
		if _, err := strconv.Atoi(asnKey); err == nil {
			asnKey = "AS" + asnKey
		}
	}
	if friendly, ok := knownLabISPByASN[asnKey]; ok {
		return friendly
	}
	name := strings.TrimSpace(rawISP)
	if name == "" {
		name = strings.TrimSpace(rawOrg)
	}
	if name == "" {
		return asnKey
	}
	// Strip leading "AS12345 " prefix (e.g. ipinfo.io's org field).
	if strings.HasPrefix(strings.ToUpper(name), "AS") {
		if sp := strings.IndexByte(name, ' '); sp > 2 {
			if _, err := strconv.Atoi(name[2:sp]); err == nil {
				name = strings.TrimSpace(name[sp+1:])
			}
		}
	}
	// Trim trailing legal suffixes so chips stay compact.
	for _, suf := range []string{
		" PTY LTD", " PTY. LTD.", " PTE. LTD.", " PTE LTD",
		" LLC", " L.L.C.", " INC.", " INC", " LTD.", " LTD",
		" PLC", " PJS", " PJSC", " CORP.", " CORP", " GMBH", " B.V.", " S.A.",
	} {
		if len(name) > len(suf)+2 && strings.HasSuffix(strings.ToUpper(name), suf) {
			name = strings.TrimSpace(strings.TrimRight(name[:len(name)-len(suf)], ",.- "))
		}
	}
	// Convert shouty ALL-CAPS strings (like "SUPERLOOP AUSTRALIA") into readable title case.
	if isAllUpperASCII(name) && len(name) > 5 {
		words := strings.Fields(name)
		for i, w := range words {
			lw := strings.ToLower(w)
			if len(w) <= 3 && (w == "ISP" || w == "MTN" || w == "MCI" || w == "TCI" || w == "TIC" || w == "USA" || w == "UK" || w == "AU" || w == "NZ" || w == "EU" || w == "IP" || w == "CDN" || w == "LTD") {
				continue
			}
			words[i] = strings.ToUpper(lw[:1]) + lw[1:]
		}
		name = strings.Join(words, " ")
	}
	if len(name) > 42 {
		name = strings.TrimSpace(name[:42]) + "…"
	}
	return name
}

func isAllUpperASCII(s string) bool {
	hasLetter := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			return false
		}
		if c >= 'A' && c <= 'Z' {
			hasLetter = true
		}
	}
	return hasLetter
}

// lookupOrEnqueueLabGeo returns cached ISP/GeoIP info for ip immediately without
// blocking. On a cache miss for a public IP, it enqueues a single background
// lookup (skipped when labXrayMocked is active unless a custom lookup hook is set).
func lookupOrEnqueueLabGeo(ip string) (labIPGeo, bool) {
	ip = canonicalLabIP(ip)
	if ip == "" {
		return labIPGeo{}, false
	}
	if isCloudflareEdgeIP(ip) {
		return labIPGeo{
			ISP:      "Cloudflare CDN Proxy",
			ASN:      "AS13335",
			IsCDN:    true,
			resolved: true,
		}, true
	}

	now := time.Now()
	labGeoMu.Lock()
	if cur, ok := labGeoCache[ip]; ok {
		ttl := labGeoCacheHitTTL
		if !cur.resolved {
			ttl = labGeoCacheFailTTL
		}
		if now.Sub(cur.fetchedAt) < ttl {
			labGeoMu.Unlock()
			return cur, cur.resolved
		}
	}
	if labGeoPending[ip] || !isPublicLookupIP(ip) {
		labGeoMu.Unlock()
		return labIPGeo{}, false
	}
	directLabMu.Lock()
	mocked := labXrayMocked
	directLabMu.Unlock()
	fn := labGeoLookupFunc
	if fn == nil {
		if mocked {
			labGeoMu.Unlock()
			return labIPGeo{}, false
		}
		fn = defaultLabGeoLookup
	}
	labGeoPending[ip] = true
	labGeoMu.Unlock()

	go func(target string, lookup func(context.Context, string) (labIPGeo, error)) {
		defer func() {
			labGeoMu.Lock()
			delete(labGeoPending, target)
			labGeoMu.Unlock()
		}()
		select {
		case labGeoSem <- struct{}{}:
			defer func() { <-labGeoSem }()
		case <-time.After(5 * time.Second):
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		g, err := lookup(ctx, target)
		if err != nil || (g.ISP == "" && g.CountryCode == "" && g.City == "") {
			g = labIPGeo{resolved: false, fetchedAt: time.Now()}
		} else {
			g.resolved = true
			g.fetchedAt = time.Now()
			if strings.EqualFold(g.ASN, "AS13335") || strings.Contains(strings.ToLower(g.ISP), "cloudflare") {
				g.IsCDN = true
				g.ISP = "Cloudflare CDN Proxy"
			}
		}
		labGeoMu.Lock()
		if len(labGeoCache) >= labGeoCacheMax {
			// Evict oldest half lazily to keep memory strictly bounded.
			cleared := 0
			for k := range labGeoCache {
				delete(labGeoCache, k)
				cleared++
				if cleared >= labGeoCacheMax/2 {
					break
				}
			}
		}
		labGeoCache[target] = g
		labGeoMu.Unlock()
	}(ip, fn)

	return labIPGeo{}, false
}

var labGeoHTTPClient = &http.Client{
	Timeout: 3500 * time.Millisecond,
}

func defaultLabGeoLookup(ctx context.Context, ip string) (labIPGeo, error) {
	if g, err := queryIPSBGeo(ctx, ip); err == nil {
		return g, nil
	}
	if g, err := queryIPWhoIsGeo(ctx, ip); err == nil {
		return g, nil
	}
	return queryIPInfoGeo(ctx, ip)
}

func labGeoHTTPGetJSON(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "PortBridge/1.0")
	req.Header.Set("Accept", "application/json")
	resp, err := labGeoHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func queryIPSBGeo(ctx context.Context, ip string) (labIPGeo, error) {
	var r struct {
		ISP         string `json:"isp"`
		Org         string `json:"asn_organization"`
		OrgAlt      string `json:"organization"`
		ASN         int    `json:"asn"`
		City        string `json:"city"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
	}
	if err := labGeoHTTPGetJSON(ctx, "https://api.ip.sb/geoip/"+url.PathEscape(ip), &r); err != nil {
		return labIPGeo{}, err
	}
	asn := ""
	if r.ASN > 0 {
		asn = fmt.Sprintf("AS%d", r.ASN)
	}
	org := r.Org
	if org == "" {
		org = r.OrgAlt
	}
	isp := normalizeLabISPName(asn, r.ISP, org)
	if isp == "" && r.CountryCode == "" {
		return labIPGeo{}, fmt.Errorf("empty ip.sb reply")
	}
	return labIPGeo{
		ISP:         isp,
		ASN:         asn,
		City:        strings.TrimSpace(r.City),
		Country:     strings.TrimSpace(r.Country),
		CountryCode: strings.ToUpper(strings.TrimSpace(r.CountryCode)),
		IsCDN:       asn == "AS13335",
	}, nil
}

func queryIPWhoIsGeo(ctx context.Context, ip string) (labIPGeo, error) {
	var r struct {
		Success     bool   `json:"success"`
		City        string `json:"city"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		Connection  struct {
			ASN int    `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"`
	}
	if err := labGeoHTTPGetJSON(ctx, "https://ipwho.is/"+url.PathEscape(ip), &r); err != nil {
		return labIPGeo{}, err
	}
	if !r.Success {
		return labIPGeo{}, fmt.Errorf("ipwho.is unsuccessful")
	}
	asn := ""
	if r.Connection.ASN > 0 {
		asn = fmt.Sprintf("AS%d", r.Connection.ASN)
	}
	return labIPGeo{
		ISP:         normalizeLabISPName(asn, r.Connection.ISP, r.Connection.Org),
		ASN:         asn,
		City:        strings.TrimSpace(r.City),
		Country:     strings.TrimSpace(r.Country),
		CountryCode: strings.ToUpper(strings.TrimSpace(r.CountryCode)),
		IsCDN:       asn == "AS13335",
	}, nil
}

func queryIPInfoGeo(ctx context.Context, ip string) (labIPGeo, error) {
	var r struct {
		City    string `json:"city"`
		Country string `json:"country"`
		Org     string `json:"org"`
	}
	if err := labGeoHTTPGetJSON(ctx, "https://ipinfo.io/"+url.PathEscape(ip)+"/json", &r); err != nil {
		return labIPGeo{}, err
	}
	asn := ""
	if strings.HasPrefix(strings.ToUpper(r.Org), "AS") {
		if sp := strings.IndexByte(r.Org, ' '); sp > 2 {
			if _, err := strconv.Atoi(r.Org[2:sp]); err == nil {
				asn = strings.ToUpper(r.Org[:sp])
			}
		}
	}
	isp := normalizeLabISPName(asn, r.Org, "")
	if isp == "" && r.Country == "" {
		return labIPGeo{}, fmt.Errorf("empty ipinfo reply")
	}
	return labIPGeo{
		ISP:         isp,
		ASN:         asn,
		City:        strings.TrimSpace(r.City),
		CountryCode: strings.ToUpper(strings.TrimSpace(r.Country)),
		IsCDN:       asn == "AS13335",
	}, nil
}

// parseXrayFromToken extracts a canonical IP address and optional port number
// from the token immediately following "from " in an Xray access log line.
// Handles "1.2.3.4:5678", "tcp:1.2.3.4:0", "[2401:db8::1]:0", "2401:db8::1:0",
// and bare IPs without a port.
func parseXrayFromToken(tok string) (string, int) {
	s := strings.TrimSpace(tok)
	for _, pref := range []string{"tcp:", "udp:", "unix:"} {
		if strings.HasPrefix(s, pref) {
			s = s[len(pref):]
			break
		}
	}
	if s == "" {
		return "", 0
	}
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		if addr, aerr := netip.ParseAddr(strings.Trim(host, "[]")); aerr == nil {
			p, _ := strconv.Atoi(portStr)
			return addr.Unmap().String(), p
		}
	}
	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return addr.Unmap().String(), 0
	}
	// Unbracketed IPv6 with trailing ":<port>" (e.g. "2401:d002::1:0")
	if idx := strings.LastIndexByte(s, ':'); idx > 0 {
		if p, perr := strconv.Atoi(s[idx+1:]); perr == nil && p >= 0 && p <= 65535 {
			if addr, aerr := netip.ParseAddr(s[:idx]); aerr == nil {
				return addr.Unmap().String(), p
			}
		}
	}
	return "", 0
}
