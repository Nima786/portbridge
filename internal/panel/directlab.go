package panel

// Panel-side orchestration for Ephemeral Direct Config Labs:
//   - Auto-creates temporary Cloudflare DNS records (Direct DNS-only & CF CDN)
//   - Issues an ephemeral Let's Encrypt SAN SSL certificate via DNS-01
//   - Launches the isolated temporary Xray lab on the chosen target server
//   - Serves a zero-login fallback Guest Test Page at /lab/<token>
//   - Automatically stops the remote lab (wiping ephemeral SSL certs & files)
//     and deletes every temporary Cloudflare DNS record on expiry or Stop.

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Nima786/portbridge/internal/agent"
)

// DirectLabSession is persisted in state.json so temporary DNS records and
// remote labs are still cleaned up reliably even across a panel restart.
type DirectLabSession struct {
	ID             string           `json:"id"`
	GuestToken     string           `json:"guest_token"`
	ServerID       string           `json:"server_id"`
	ServerName     string           `json:"server_name"`
	ServerAddr     string           `json:"server_addr"`
	DirectDomain   string           `json:"direct_domain,omitempty"`
	CDNDomain      string           `json:"cdn_domain,omitempty"`
	CleanCFIP      string           `json:"clean_cf_ip,omitempty"`
	CertSource     string           `json:"cert_source,omitempty"`
	HTTPSPort      int              `json:"https_port,omitempty"`
	GuestURL       string           `json:"guest_url,omitempty"`
	SubURL         string           `json:"sub_url,omitempty"`
	FragSubURL     string           `json:"frag_sub_url,omitempty"`
	PanelGuest     string           `json:"panel_guest_url,omitempty"`
	PanelSub       string           `json:"panel_sub_url,omitempty"`
	PanelFragSub   string           `json:"panel_frag_sub_url,omitempty"`
	StartedAt      time.Time        `json:"started_at"`
	ExpiresAt      time.Time        `json:"expires_at"`
	CFRecords      []cfLabRecordRef `json:"cf_records,omitempty"`
	CleanupPending bool             `json:"cleanup_pending,omitempty"`
}

// DirectLabReportConfig stores a compact snapshot of one config's final test
// result so saved lab history remains small in state.json while still allowing
// recipe/JSON export and 3X-UI push for winning configs after auto-wipe.
type DirectLabReportConfig struct {
	ID           string           `json:"id"`
	Name         string           `json:"name"`
	Category     string           `json:"category"`
	Protocol     string           `json:"protocol"`
	Transport    string           `json:"transport"`
	Security     string           `json:"security"`
	Port         int              `json:"port"`
	Status       string           `json:"status"`
	TrafficHits  int64            `json:"traffic_hits"`
	BytesUp      int64            `json:"bytes_up,omitempty"`
	BytesDown    int64            `json:"bytes_down,omitempty"`
	Sustained    bool             `json:"sustained,omitempty"`
	UniqueIPs    []string         `json:"unique_ips,omitempty"`
	HitsByIP     map[string]int64 `json:"hits_by_ip,omitempty"`
	Recipe       string           `json:"recipe"`
	DeployTarget string           `json:"deploy_target,omitempty"`
	DeployJSON   string           `json:"deploy_json,omitempty"`
}

// DirectLabReport is an archived summary of a completed Direct Config Lab run.
type DirectLabReport struct {
	ID             string                   `json:"id"`
	ServerID       string                   `json:"server_id"`
	ServerName     string                   `json:"server_name"`
	ServerAddr     string                   `json:"server_addr"`
	ServerIPv6     string                   `json:"server_ipv6,omitempty"`
	StartedAt      time.Time                `json:"started_at"`
	EndedAt        time.Time                `json:"ended_at"`
	EndReason      string                   `json:"end_reason"`
	XrayVersion    string                   `json:"xray_version,omitempty"`
	SingBoxVersion string                   `json:"singbox_version,omitempty"`
	HTTPSPort      int                      `json:"https_port,omitempty"`
	TotalConfigs   int                      `json:"total_configs"`
	WorkingCount   int                      `json:"working_count"`
	SustainedCount int                      `json:"sustained_count"`
	Visitors       []agent.DirectLabVisitor `json:"visitors,omitempty"`
	Configs        []DirectLabReportConfig  `json:"configs,omitempty"`
}

const maxDirectLabHistory = 20

type startDirectLabRequest struct {
	ServerID        string   `json:"server_id"`
	TTLMinutes      int      `json:"ttl_minutes"`
	CFAccountID     string   `json:"cf_account_id"`
	CFZoneID        string   `json:"cf_zone_id"`
	CFZoneName      string   `json:"cf_zone_name"`
	DirectSub       string   `json:"direct_sub"`
	CDNSub          string   `json:"cdn_sub"`
	CleanCFIP       string   `json:"clean_cf_ip"`
	IncludeReality  bool     `json:"include_reality"`
	IncludeDirect   bool     `json:"include_direct"`
	IncludeCDN      bool     `json:"include_cdn"`
	IncludePlain    bool     `json:"include_plain"`
	IncludeUDP      bool     `json:"include_udp"`
	IncludeFragment bool     `json:"include_fragment"`
	IncludeNextGen  bool     `json:"include_nextgen"`
	IncludeIPv6     bool     `json:"include_ipv6"`
	RealitySNIs     []string `json:"reality_snis,omitempty"`
}

func buildLabFQDN(raw, zoneName string) (string, error) {
	s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	z := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zoneName)), ".")
	if s == "" {
		return "", nil
	}
	if z != "" {
		if s == "@" || s == z {
			return "", fmt.Errorf("use a temporary subdomain (like dl-test.%s), not the root domain %s", z, z)
		}
		if strings.HasSuffix(s, "."+z) {
			// Already full FQDN inside zone.
		} else if !strings.Contains(s, ".") {
			s = s + "." + z
		} else {
			return "", fmt.Errorf("%q is not inside the selected Cloudflare zone %q", s, z)
		}
	}
	if !validDomain(s) {
		return "", fmt.Errorf("%q is not a valid subdomain name", s)
	}
	return s, nil
}

func (p *Panel) serverNameAndAddr(id string) (name, addr, ipv4 string, ok bool) {
	if id == "this" {
		st := p.store.get()
		ov := agent.LocalOverview(p.tunnelsDir)
		name = st.ThisName
		if name == "" {
			name = ov.Hostname
		}
		if len(ov.IPv4) > 0 {
			addr = ov.IPv4[0]
			ipv4 = ov.IPv4[0]
		} else if len(ov.IPv6) > 0 {
			addr = ov.IPv6[0]
		}
		if name == "" {
			name = "This Server"
		}
		return name, addr, ipv4, true
	}
	srv, found := p.serverByID(id)
	if !found {
		return "", "", "", false
	}
	name = srv.Name
	if name == "" {
		name = srv.Address
	}
	addr = srv.Address
	if ip := net.ParseIP(addr); ip != nil && ip.To4() != nil {
		ipv4 = addr
	} else {
		p.fleet.mu.Lock()
		if h := p.fleet.by[id]; h != nil && h.overview != nil && len(h.overview.IPv4) > 0 {
			ipv4 = h.overview.IPv4[0]
		}
		p.fleet.mu.Unlock()
		if ipv4 == "" {
			rv4, _ := resolveAddressIPs(addr)
			ipv4 = rv4
		}
	}
	return name, addr, ipv4, true
}

func (p *Panel) panelBaseOrigin() string {
	cfg := p.getConfig()
	_, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return ""
	}
	suffix := ":" + port
	if port == "443" {
		suffix = ""
	}
	if cfg.Domain != "" {
		return "https://" + cfg.Domain + suffix
	}
	if u := publicURLFor(cfg); u != "" {
		return strings.TrimRight(u, "/")
	}
	return ""
}

// activeDirectLabCount returns the number of active (non-tombstoned,
// non-expired) Direct Config Lab sessions tracked by the panel.
func (p *Panel) activeDirectLabCount() int {
	now := time.Now().UTC()
	n := 0
	for _, s := range p.store.get().DirectLabs {
		if s.CleanupPending {
			continue
		}
		if !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt) {
			continue
		}
		n++
	}
	return n
}

// handleListDirectLabs returns all active Direct Config Lab sessions enriched
// with live status & access-log traffic counts from each target server, plus
// saved finished lab reports.
func (p *Panel) handleListDirectLabs(w http.ResponseWriter, r *http.Request, _ authed) {
	st := p.store.get()
	sessions := st.DirectLabs
	type labView struct {
		Session DirectLabSession       `json:"session"`
		Live    *agent.DirectLabStatus `json:"live,omitempty"`
		Error   string                 `json:"error,omitempty"`
	}
	active := make([]DirectLabSession, 0, len(sessions))
	for _, s := range sessions {
		if !s.CleanupPending {
			active = append(active, s)
		}
	}
	out := make([]labView, len(active))
	var wg sync.WaitGroup
	for i, s := range active {
		wg.Add(1)
		go func(idx int, sess DirectLabSession) {
			defer wg.Done()
			lv := labView{Session: sess}
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			stCode, body, err := p.callServer(ctx, sess.ServerID, http.MethodGet, "/api/directlab/status", nil, overviewLimit)
			cancel()
			if err != nil {
				lv.Error = plainAgentError(err)
			} else if stCode == http.StatusOK {
				var live agent.DirectLabStatus
				if jerr := json.Unmarshal(body, &live); jerr == nil {
					lv.Live = &live
				}
			} else if stCode == http.StatusNotFound {
				lv.Error = "Target server needs PortBridge v0.17.80+ for Direct Config Lab."
			} else {
				lv.Error = fmt.Sprintf("agent returned HTTP %d", stCode)
			}
			out[idx] = lv
		}(i, s)
	}
	wg.Wait()
	history := st.DirectLabHistory
	if history == nil {
		history = []DirectLabReport{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"labs": out, "history": history})
}

// handleProbeDirectLab inspects a server's xray binary and free CF-compatible ports.
func (p *Panel) handleProbeDirectLab(w http.ResponseWriter, r *http.Request, _ authed) {
	var req struct {
		ServerID string `json:"server_id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.ServerID = strings.TrimSpace(req.ServerID)
	if req.ServerID == "" {
		writeErr(w, http.StatusBadRequest, "Select a server to inspect.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	status, body, err := p.callServer(ctx, req.ServerID, http.MethodGet, "/api/directlab/probe", nil, overviewLimit)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "Could not reach server: "+plainAgentError(err))
		return
	}
	if status == http.StatusNotFound {
		writeErr(w, http.StatusBadRequest, "This server is running an older PortBridge version. Update it to v0.17.80+ first.")
		return
	}
	if status != http.StatusOK {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("Server returned HTTP %d.", status))
		return
	}
	var info agent.DirectLabProbeInfo
	if err := json.Unmarshal(body, &info); err != nil {
		writeErr(w, http.StatusBadGateway, "Invalid probe response from server.")
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// handleStartDirectLab validates inputs and launches an async setup job that
// creates temporary CF DNS records, issues an ephemeral Let's Encrypt SSL cert
// via DNS-01, and starts the isolated Direct Config Lab on the target server.
func (p *Panel) handleStartDirectLab(w http.ResponseWriter, r *http.Request, _ authed) {
	var req startDirectLabRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	req.ServerID = strings.TrimSpace(req.ServerID)
	req.CFAccountID = strings.TrimSpace(req.CFAccountID)
	req.CFZoneID = strings.TrimSpace(req.CFZoneID)
	req.CFZoneName = strings.TrimSpace(req.CFZoneName)
	req.CleanCFIP = strings.TrimSpace(req.CleanCFIP)

	srvName, srvAddr, srvIPv4, ok := p.serverNameAndAddr(req.ServerID)
	if !ok {
		writeErr(w, http.StatusNotFound, "That server is not in the panel.")
		return
	}
	if req.TTLMinutes <= 0 {
		req.TTLMinutes = 60
	}
	if req.TTLMinutes < 5 || req.TTLMinutes > 10080 {
		writeErr(w, http.StatusBadRequest, "Expiration time must be between 5 minutes and 7 days (10080 minutes).")
		return
	}

	directFQDN, err := buildLabFQDN(req.DirectSub, req.CFZoneName)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "Direct TLS subdomain: "+err.Error())
		return
	}
	cdnFQDN, err := buildLabFQDN(req.CDNSub, req.CFZoneName)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "Cloudflare CDN subdomain: "+err.Error())
		return
	}
	if directFQDN != "" && cdnFQDN != "" && strings.EqualFold(directFQDN, cdnFQDN) {
		writeErr(w, http.StatusBadRequest, "Direct Real TLS and Cloudflare CDN must use two different subdomains (one DNS-only and one Cloudflare-proxied).")
		return
	}
	if req.CleanCFIP != "" && net.ParseIP(req.CleanCFIP) == nil {
		writeErr(w, http.StatusBadRequest, "Clean Cloudflare IP must be a valid IPv4 or IPv6 address.")
		return
	}
	if req.IncludeDirect && directFQDN == "" {
		writeErr(w, http.StatusBadRequest, "Enter a Direct TLS subdomain (or uncheck Direct Real TLS).")
		return
	}
	if req.IncludeCDN && cdnFQDN == "" {
		writeErr(w, http.StatusBadRequest, "Enter a Cloudflare CDN subdomain (or uncheck Cloudflare CDN).")
		return
	}
	if !req.IncludeReality && !req.IncludeDirect && !req.IncludeCDN && !req.IncludePlain && !req.IncludeUDP && !req.IncludeFragment && !req.IncludeNextGen {
		writeErr(w, http.StatusBadRequest, "Select at least one protocol group to test.")
		return
	}
	var cleanSNIs []string
	for _, raw := range req.RealitySNIs {
		s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if s == "" {
			continue
		}
		if !validDomain(s) {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("Invalid Reality SNI %q — enter plain hostnames like www.samsung.com.", raw))
			return
		}
		cleanSNIs = append(cleanSNIs, s)
		if len(cleanSNIs) >= 3 {
			break
		}
	}
	req.RealitySNIs = cleanSNIs
	if req.CFZoneID != "" && !validCFID(req.CFZoneID) {
		writeErr(w, http.StatusBadRequest, "Invalid Cloudflare zone ID.")
		return
	}

	id := newID(9)
	j := &job{started: time.Now()}
	p.jobsMu.Lock()
	p.jobs[id] = j
	for k, o := range p.jobs {
		if k != id && o.view().Done && time.Since(o.started) > 15*time.Minute {
			delete(p.jobs, k)
		}
	}
	p.jobsMu.Unlock()
	go func() {
		sessID, err := p.runStartDirectLab(j, req, srvName, srvAddr, srvIPv4, directFQDN, cdnFQDN)
		j.finish(sessID, err)
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"job": id})
}

func (p *Panel) runStartDirectLab(
	j *job,
	req startDirectLabRequest,
	srvName, srvAddr, srvIPv4, directFQDN, cdnFQDN string,
) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	// 1. Probe target server first so we fail fast before touching DNS or Let's Encrypt.
	j.say("Checking Xray-core and free ports on %s...", srvName)
	stCode, body, err := p.callServer(ctx, req.ServerID, http.MethodGet, "/api/directlab/probe", nil, overviewLimit)
	if err != nil {
		return "", fmt.Errorf("could not reach %s: %s", srvName, plainAgentError(err))
	}
	if stCode == http.StatusNotFound {
		return "", fmt.Errorf("%s is running an older PortBridge version; update it to v0.17.80+ first", srvName)
	}
	if stCode != http.StatusOK {
		return "", fmt.Errorf("%s answered HTTP %d when checking lab readiness", srvName, stCode)
	}
	var probe agent.DirectLabProbeInfo
	if err := json.Unmarshal(body, &probe); err != nil {
		return "", errors.New("could not read lab probe response from server")
	}
	needXray := req.IncludeReality || req.IncludeDirect || req.IncludeCDN || req.IncludePlain || req.IncludeUDP || req.IncludeFragment
	if needXray {
		if probe.XrayFound {
			j.say("Found Xray %s on %s.", probe.XrayVersion, srvName)
		} else {
			j.say("Xray-core not installed on %s yet — agent will auto-download official Xray-core (~16 MB) automatically.", srvName)
		}
	}
	if req.IncludeNextGen {
		if probe.SingBoxFound {
			j.say("Found sing-box %s on %s (ready for Hysteria2, TUIC v5 & AnyTLS).", probe.SingBoxVersion, srvName)
		} else {
			j.say("sing-box not cached yet on %s — agent will download it automatically for Hysteria2/TUIC/AnyTLS.", srvName)
		}
	}

	// 2. Stop and clean up any previous Direct Lab session on this same server first.
	for _, old := range p.store.get().DirectLabs {
		if old.ServerID == req.ServerID {
			j.say("Cleaning up previous temporary lab %s on %s...", old.ID, srvName)
			_, _ = p.stopAndCleanDirectLabWithReason(ctx, old.ID, "replaced")
		}
	}

	// 3. Auto-create temporary Cloudflare DNS records & issue ephemeral Let's Encrypt SSL via DNS-01.
	var cfRefs []cfLabRecordRef
	var cfTok string
	rollbackCF := true
	startedRemote := false
	defer func() {
		if !rollbackCF {
			return
		}
		dctx, dcancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer dcancel()
		if startedRemote {
			// Best-effort stop on the remote agent so a failed/timed-out start
			// never leaves an orphaned lab running without DNS records.
			sctx, scancel := context.WithTimeout(dctx, 6*time.Second)
			_, _, _ = p.callServer(sctx, req.ServerID, http.MethodPost, "/api/directlab/stop", nil, overviewLimit)
			scancel()
		}
		for _, rec := range cfRefs {
			if rec.CreatedByLab {
				_ = deleteLabCFRecord(dctx, cfTok, rec.ZoneID, rec.RecordID)
			}
		}
	}()

	var certPEM, keyPEM, certSource string
	var sslDomains []string
	if req.IncludeDirect && directFQDN != "" {
		sslDomains = append(sslDomains, directFQDN)
	}
	if req.IncludeCDN && cdnFQDN != "" {
		sslDomains = append(sslDomains, cdnFQDN)
	}

	if req.CFZoneID != "" && len(sslDomains) > 0 {
		acct, tok, err := p.cfTokenFor(req.CFAccountID)
		if err != nil {
			return "", fmt.Errorf("Cloudflare account error: %w", err)
		}
		cfTok = tok
		dnsIP := srvIPv4
		if dnsIP == "" {
			dnsIP = srvAddr
		}
		if req.IncludeDirect && directFQDN != "" {
			j.say("Creating temporary DNS-only A record %s -> %s in Cloudflare...", directFQDN, dnsIP)
			ref, err := ensureLabCFRecord(ctx, cfTok, acct.ID, req.CFZoneID, directFQDN, dnsIP, false)
			if err != nil {
				return "", err
			}
			cfRefs = append(cfRefs, ref)
		}
		if req.IncludeCDN && cdnFQDN != "" {
			j.say("Creating temporary Cloudflare-proxied (CDN) A record %s -> %s...", cdnFQDN, dnsIP)
			ref, err := ensureLabCFRecord(ctx, cfTok, acct.ID, req.CFZoneID, cdnFQDN, dnsIP, true)
			if err != nil {
				return "", err
			}
			cfRefs = append(cfRefs, ref)
		}

		j.say("Issuing ephemeral Let's Encrypt SSL certificate via Cloudflare DNS-01 for %s (takes ~15–25s)...", strings.Join(sslDomains, ", "))
		cfg := p.getConfig()
		cPEM, kPEM, err := issueLabCertViaCloudflareDNS01(ctx, p.dir, cfg.ACMEDirectory, cfg.Email, cfTok, req.CFZoneID, sslDomains)
		if err != nil {
			return "", fmt.Errorf("could not issue temporary Let's Encrypt SSL: %w", err)
		}
		certPEM = cPEM
		keyPEM = kPEM
		certSource = "letsencrypt-dns01"
		j.say("Ephemeral Let's Encrypt SSL certificate issued (will auto-wipe on expiry).")
	}

	// 4. Launch isolated Direct Config Lab on the target server.
	srvIPv6 := strings.TrimSpace(probe.IPv6)
	if srvIPv6 == "" && req.ServerID != "this" {
		if srv, ok := p.serverByID(req.ServerID); ok && len(srv.IPv6) > 0 {
			srvIPv6 = strings.TrimSpace(srv.IPv6[0])
		}
	}
	if req.IncludeIPv6 && srvIPv6 != "" {
		j.say("Detected public IPv6 %s on %s — adding focused IPv6 direct test variants.", srvIPv6, srvName)
	}
	sessionID := "lab_" + newID(6)
	guestToken := newID(16)
	startReq := agent.DirectLabStartRequest{
		SessionID:       sessionID,
		GuestToken:      guestToken,
		ServerAddr:      srvAddr,
		ServerIPv6:      srvIPv6,
		DirectDomain:    directFQDN,
		CDNDomain:       cdnFQDN,
		CleanCFIP:       req.CleanCFIP,
		CertPEM:         certPEM,
		KeyPEM:          keyPEM,
		CertSource:      certSource,
		TTLSeconds:      req.TTLMinutes * 60,
		IncludeReality:  req.IncludeReality,
		IncludeDirect:   req.IncludeDirect,
		IncludeCDN:      req.IncludeCDN,
		IncludePlain:    req.IncludePlain,
		IncludeUDP:      req.IncludeUDP,
		IncludeFragment: req.IncludeFragment,
		IncludeNextGen:  req.IncludeNextGen,
		IncludeIPv6:     req.IncludeIPv6 && srvIPv6 != "",
		RealitySNIs:     req.RealitySNIs,
	}
	j.say("Starting isolated Direct Config Lab on %s (expires in %d min)...", srvName, req.TTLMinutes)
	startedRemote = true
	startWait := 45 * time.Second
	if (needXray && !probe.XrayFound) || (req.IncludeNextGen && !probe.SingBoxFound) {
		startWait = 150 * time.Second
	}
	sctx, scancel := context.WithTimeout(ctx, startWait)
	var live agent.DirectLabStatus
	stCode, err = p.callJSON(sctx, req.ServerID, "/api/directlab/start", startReq, &live)
	scancel()
	if err != nil {
		return "", fmt.Errorf("starting direct lab on %s: %w", srvName, err)
	}
	if stCode != http.StatusOK || !live.Active {
		if live.Error != "" {
			return "", errors.New(live.Error)
		}
		return "", fmt.Errorf("server failed to start Direct Config Lab (HTTP %d)", stCode)
	}

	panelOrigin := p.panelBaseOrigin()
	var panelGuest, panelSub, panelFragSub string
	if panelOrigin != "" {
		panelGuest = panelOrigin + "/lab/" + guestToken
		panelSub = panelGuest + "/sub"
		if live.FragSubURL != "" || req.IncludeFragment {
			panelFragSub = panelGuest + "/sub-frag"
		}
	}
	guestURL := live.GuestURL
	subURL := live.SubURL
	fragSubURL := live.FragSubURL
	if guestURL == "" {
		guestURL = panelGuest
		subURL = panelSub
		if fragSubURL == "" {
			fragSubURL = panelFragSub
		}
	}

	now := time.Now().UTC()
	sess := DirectLabSession{
		ID:           sessionID,
		GuestToken:   guestToken,
		ServerID:     req.ServerID,
		ServerName:   srvName,
		ServerAddr:   srvAddr,
		DirectDomain: directFQDN,
		CDNDomain:    cdnFQDN,
		CleanCFIP:    req.CleanCFIP,
		CertSource:   live.CertSource,
		HTTPSPort:    live.HTTPSPort,
		GuestURL:     guestURL,
		SubURL:       subURL,
		FragSubURL:   fragSubURL,
		PanelGuest:   panelGuest,
		PanelSub:     panelSub,
		PanelFragSub: panelFragSub,
		StartedAt:    now,
		ExpiresAt:    now.Add(time.Duration(req.TTLMinutes) * time.Minute),
		CFRecords:    cfRefs,
	}
	if err := p.store.update(func(st *State) error {
		st.DirectLabs = append(st.DirectLabs, sess)
		return nil
	}); err != nil {
		_, _, _ = p.callServer(ctx, req.ServerID, http.MethodPost, "/api/directlab/stop", nil, overviewLimit)
		return "", fmt.Errorf("saving lab session: %w", err)
	}

	rollbackCF = false
	cfgCnt := live.ConfigCount
	if cfgCnt == 0 {
		cfgCnt = len(live.Configs)
	}
	j.say("Direct Config Lab is live with %d test configs on %s! Zero-login Guest Link ready.", cfgCnt, srvName)
	logf("started direct config lab %s on %q (%d configs, expires %s)", sessionID, srvName, cfgCnt, sess.ExpiresAt.Format(time.RFC3339))
	return sessionID, nil
}

// handleGetDirectLabDeploy returns the ready-to-paste 3X-UI / sing-box deploy
// JSON for a single config on demand (from either an active remote lab or an
// archived Past Lab Report).
func (p *Panel) handleGetDirectLabDeploy(w http.ResponseWriter, r *http.Request, _ authed) {
	sessID := strings.TrimSpace(r.PathValue("id"))
	cfgID := strings.TrimSpace(r.PathValue("cfg"))
	if sessID == "" || cfgID == "" {
		writeErr(w, http.StatusBadRequest, "Missing session ID or config ID.")
		return
	}
	st := p.store.get()
	for _, s := range st.DirectLabs {
		if s.ID == sessID && !s.CleanupPending {
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			stCode, body, err := p.callServer(ctx, s.ServerID, http.MethodGet,
				"/api/directlab/deploy?id="+url.QueryEscape(cfgID), nil, overviewLimit)
			cancel()
			if err != nil {
				writeErr(w, http.StatusBadGateway, "Could not reach server: "+plainAgentError(err))
				return
			}
			if stCode != http.StatusOK {
				writeErr(w, http.StatusNotFound, "Deploy JSON is not available for that config (update the target server to v0.17.92+).")
				return
			}
			var out struct {
				OK           bool   `json:"ok"`
				ID           string `json:"id"`
				DeployTarget string `json:"deploy_target"`
				DeployJSON   string `json:"deploy_json"`
			}
			if err := json.Unmarshal(body, &out); err != nil || !out.OK || out.DeployJSON == "" {
				writeErr(w, http.StatusBadGateway, "Invalid deploy response from server.")
				return
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
	}
	for _, rep := range st.DirectLabHistory {
		if rep.ID == sessID {
			for _, c := range rep.Configs {
				if c.ID == cfgID && c.DeployJSON != "" {
					writeJSON(w, http.StatusOK, map[string]any{
						"ok":            true,
						"id":            c.ID,
						"deploy_target": c.DeployTarget,
						"deploy_json":   c.DeployJSON,
					})
					return
				}
			}
		}
	}
	writeErr(w, http.StatusNotFound, "Deploy JSON for that Direct Lab config was not found.")
}

// handleExtendDirectLab adds time (+30m / +60m, etc.) to an active Direct Lab
// session on both the remote server and panel state without restarting anything.
func (p *Panel) handleExtendDirectLab(w http.ResponseWriter, r *http.Request, _ authed) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "Missing lab session ID.")
		return
	}
	var req struct {
		AddMinutes int `json:"add_minutes"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.AddMinutes <= 0 {
		req.AddMinutes = 30
	}
	if req.AddMinutes < 5 || req.AddMinutes > 4320 {
		writeErr(w, http.StatusBadRequest, "Extension must be between 5 minutes and 3 days (4320 minutes).")
		return
	}
	var target DirectLabSession
	found := false
	for _, s := range p.store.get().DirectLabs {
		if s.ID == id && !s.CleanupPending {
			target = s
			found = true
			break
		}
	}
	if !found {
		writeErr(w, http.StatusNotFound, "That Direct Lab session was not found.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	var live agent.DirectLabStatus
	stCode, err := p.callJSON(ctx, target.ServerID, "/api/directlab/extend", map[string]any{
		"session_id":  target.ID,
		"add_seconds": req.AddMinutes * 60,
	}, &live)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "Could not reach server to extend lab: "+plainAgentError(err))
		return
	}
	if stCode == http.StatusNotFound {
		writeErr(w, http.StatusBadRequest, "This server needs PortBridge v0.17.91+ to extend a running Direct Lab (or the lab already expired).")
		return
	}
	if stCode != http.StatusOK || !live.Active {
		msg := live.Error
		if msg == "" {
			msg = fmt.Sprintf("Server returned HTTP %d when extending Direct Lab.", stCode)
		}
		writeErr(w, http.StatusBadGateway, msg)
		return
	}
	newExp, perr := time.Parse(time.RFC3339, live.ExpiresAt)
	if perr != nil {
		newExp = target.ExpiresAt.Add(time.Duration(req.AddMinutes) * time.Minute)
	}
	if err := p.store.update(func(st *State) error {
		for i := range st.DirectLabs {
			if st.DirectLabs[i].ID == id {
				st.DirectLabs[i].ExpiresAt = newExp
				break
			}
		}
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "Could not save new expiration time: "+err.Error())
		return
	}
	logf("extended direct config lab %s on %q by +%dm (expires %s)", target.ID, target.ServerName, req.AddMinutes, newExp.Format(time.RFC3339))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"expires_at":    newExp.Format(time.RFC3339),
		"remaining_sec": live.RemainingSec,
	})
}

// handleDeleteDirectLabHistory removes a single archived Direct Lab report.
func (p *Panel) handleDeleteDirectLabHistory(w http.ResponseWriter, r *http.Request, _ authed) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "Missing history report ID.")
		return
	}
	removed := false
	if err := p.store.update(func(st *State) error {
		out := st.DirectLabHistory[:0]
		for _, rep := range st.DirectLabHistory {
			if rep.ID == id {
				removed = true
				continue
			}
			out = append(out, rep)
		}
		st.DirectLabHistory = out
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !removed {
		writeErr(w, http.StatusNotFound, "That Direct Lab history report was not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleClearDirectLabHistory deletes all archived Direct Lab reports.
func (p *Panel) handleClearDirectLabHistory(w http.ResponseWriter, _ *http.Request, _ authed) {
	if err := p.store.update(func(st *State) error {
		st.DirectLabHistory = nil
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handlePushDirectLab3XUI sends a winning 3X-UI inbound JSON to a 3X-UI panel
// using one-time credentials that are never persisted or logged. If server_id
// is provided (not "direct"), the request is relayed over the encrypted agent
// link to that server so even localhost (127.0.0.1) 3X-UI panels are reachable.
func (p *Panel) handlePushDirectLab3XUI(w http.ResponseWriter, r *http.Request, _ authed) {
	var req struct {
		ServerID string `json:"server_id"`
		agent.Push3XUIRequest
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	srvID := strings.TrimSpace(req.ServerID)
	ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
	defer cancel()

	if srvID != "" && srvID != "direct" && srvID != "this" {
		var out struct {
			agent.Push3XUIResult
			Error string `json:"error,omitempty"`
		}
		stCode, err := p.callJSON(ctx, srvID, "/api/directlab/push-3xui", req.Push3XUIRequest, &out)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "Could not reach server agent: "+plainAgentError(err))
			return
		}
		if stCode == http.StatusNotFound {
			writeErr(w, http.StatusBadRequest, "Target server needs PortBridge v0.17.91+ for server-relayed 3X-UI push (switch Route to 'Direct from Panel' or update the server).")
			return
		}
		if stCode != http.StatusOK || !out.OK {
			msg := out.Error
			if msg == "" {
				msg = fmt.Sprintf("3X-UI push failed (HTTP %d).", stCode)
			}
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		writeJSON(w, http.StatusOK, out.Push3XUIResult)
		return
	}

	res, err := agent.PushInboundTo3XUI(ctx, req.Push3XUIRequest)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleStopDirectLab immediately stops a lab session, wipes remote ephemeral
// certs & Xray files, and deletes all temporary Cloudflare DNS records.
func (p *Panel) handleStopDirectLab(w http.ResponseWriter, r *http.Request, _ authed) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "Missing lab session ID.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	deletedDNS, err := p.stopAndCleanDirectLabWithReason(ctx, id, "stopped")
	if err != nil {
		if errors.Is(err, errNoServer) {
			writeErr(w, http.StatusNotFound, "That Direct Lab session was not found.")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"deleted_dns": deletedDNS,
	})
}

func (p *Panel) stopAndCleanDirectLab(ctx context.Context, sessionID string) (int, error) {
	return p.stopAndCleanDirectLabWithReason(ctx, sessionID, "stopped")
}

func buildDirectLabReport(target DirectLabSession, live *agent.DirectLabStatus, reason string) DirectLabReport {
	rep := DirectLabReport{
		ID:         target.ID,
		ServerID:   target.ServerID,
		ServerName: target.ServerName,
		ServerAddr: target.ServerAddr,
		StartedAt:  target.StartedAt,
		EndedAt:    time.Now().UTC(),
		EndReason:  reason,
		HTTPSPort:  target.HTTPSPort,
	}
	if live == nil {
		return rep
	}
	rep.ServerIPv6 = live.ServerIPv6
	rep.XrayVersion = live.XrayVersion
	rep.SingBoxVersion = live.SingBoxVersion
	if live.HTTPSPort > 0 {
		rep.HTTPSPort = live.HTTPSPort
	}
	rep.Visitors = append([]agent.DirectLabVisitor(nil), live.Visitors...)
	rep.TotalConfigs = len(live.Configs)
	rep.Configs = make([]DirectLabReportConfig, 0, len(live.Configs))
	for _, c := range live.Configs {
		if c.Status == "working" {
			rep.WorkingCount++
		}
		if c.Sustained {
			rep.SustainedCount++
		}
		dj := ""
		if c.Status == "working" {
			// Persist DeployJSON for winning configs so users can export or push to 3X-UI later.
			dj = c.DeployJSON
		}
		rep.Configs = append(rep.Configs, DirectLabReportConfig{
			ID:           c.ID,
			Name:         c.Name,
			Category:     c.Category,
			Protocol:     c.Protocol,
			Transport:    c.Transport,
			Security:     c.Security,
			Port:         c.Port,
			Status:       c.Status,
			TrafficHits:  c.TrafficHits,
			BytesUp:      c.BytesUp,
			BytesDown:    c.BytesDown,
			Sustained:    c.Sustained,
			UniqueIPs:    append([]string(nil), c.UniqueIPs...),
			HitsByIP:     c.HitsByIP,
			Recipe:       c.Recipe,
			DeployTarget: c.DeployTarget,
			DeployJSON:   dj,
		})
	}
	return rep
}

func (p *Panel) stopAndCleanDirectLabWithReason(ctx context.Context, sessionID, reason string) (int, error) {
	var target DirectLabSession
	found := false
	for _, s := range p.store.get().DirectLabs {
		if s.ID == sessionID {
			target = s
			found = true
			break
		}
	}
	if !found {
		return 0, errNoServer
	}

	// 0. Best-effort snapshot of final live test results BEFORE wiping the remote
	// agent (skipped on CleanupPending retry tombstones so reports aren't duplicated).
	var report *DirectLabReport
	if !target.CleanupPending {
		qctx, qcancel := context.WithTimeout(ctx, 4*time.Second)
		stCode, body, qerr := p.callServer(qctx, target.ServerID, http.MethodGet, "/api/directlab/status?deploy_working=1", nil, overviewLimit)
		qcancel()
		var livePtr *agent.DirectLabStatus
		if qerr == nil && stCode == http.StatusOK {
			var live agent.DirectLabStatus
			if json.Unmarshal(body, &live) == nil && (live.Active || len(live.Configs) > 0) {
				livePtr = &live
			}
		}
		r := buildDirectLabReport(target, livePtr, reason)
		report = &r
	}

	// 1. Stop isolated xray + wipe ephemeral certs & firewall rules on target server.
	sctx, scancel := context.WithTimeout(ctx, 10*time.Second)
	_, _, _ = p.callServer(sctx, target.ServerID, http.MethodPost, "/api/directlab/stop", nil, overviewLimit)
	scancel()

	// 2. Delete every temporary Cloudflare DNS record created by this lab session.
	// Any record whose deletion fails due to a transient Cloudflare API/network
	// error is kept in a hidden CleanupPending tombstone so the 30s background
	// reaper retries until 0 temporary records remain.
	deletedDNS := 0
	var failedCF []cfLabRecordRef
	for _, rec := range target.CFRecords {
		if !rec.CreatedByLab {
			continue
		}
		_, tok, err := p.cfTokenFor(rec.AccountID)
		if err != nil {
			continue
		}
		dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
		if derr := deleteLabCFRecord(dctx, tok, rec.ZoneID, rec.RecordID); derr == nil {
			deletedDNS++
		} else {
			failedCF = append(failedCF, rec)
		}
		dcancel()
	}

	// 3. Remove session from persistent state.json (or retain only failed CF
	// records in a hidden CleanupPending tombstone for automatic retry) and archive
	// its final report in DirectLabHistory (newest first, max 20).
	if err := p.store.update(func(st *State) error {
		out := st.DirectLabs[:0]
		for _, s := range st.DirectLabs {
			if s.ID == sessionID {
				if len(failedCF) > 0 {
					s.CleanupPending = true
					s.CFRecords = failedCF
					s.ExpiresAt = time.Now().UTC().Add(-time.Minute)
					out = append(out, s)
				}
				continue
			}
			out = append(out, s)
		}
		st.DirectLabs = out
		if report != nil {
			hist := make([]DirectLabReport, 0, len(st.DirectLabHistory)+1)
			hist = append(hist, *report)
			for _, existing := range st.DirectLabHistory {
				if existing.ID == report.ID {
					continue
				}
				hist = append(hist, existing)
				if len(hist) >= maxDirectLabHistory {
					break
				}
			}
			st.DirectLabHistory = hist
		}
		return nil
	}); err != nil {
		return deletedDNS, err
	}

	if len(failedCF) > 0 {
		logf("stopped direct config lab %s on %q (wiped remote certs, deleted %d temp CF DNS record(s); retrying %d failed CF record(s) in background)",
			target.ID, target.ServerName, deletedDNS, len(failedCF))
	} else {
		logf("stopped direct config lab %s on %q (wiped remote certs, deleted %d temp CF DNS record(s))",
			target.ID, target.ServerName, deletedDNS)
	}
	return deletedDNS, nil
}

// runDirectLabReaper periodically cleans up expired lab sessions (deleting
// temporary Cloudflare DNS records and ensuring remote certs are wiped).
func (p *Panel) runDirectLabReaper(ctx context.Context) {
	p.reapExpiredDirectLabs()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			p.reapExpiredDirectLabs()
		}
	}
}

func (p *Panel) reapExpiredDirectLabs() {
	now := time.Now().UTC()
	for _, s := range p.store.get().DirectLabs {
		if s.CleanupPending || (!s.ExpiresAt.IsZero() && now.After(s.ExpiresAt)) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			_, _ = p.stopAndCleanDirectLabWithReason(ctx, s.ID, "expired")
			cancel()
		}
	}
}

// ---------------------------------------------------------------------------
// Zero-Login Public Guest Test Portal on Panel (/lab/<token>...)
// ---------------------------------------------------------------------------

func (p *Panel) findDirectLabByToken(tok string) (DirectLabSession, bool) {
	if tok == "" {
		return DirectLabSession{}, false
	}
	now := time.Now().UTC()
	var matched DirectLabSession
	found := false
	for _, s := range p.store.get().DirectLabs {
		if s.CleanupPending {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(s.GuestToken), []byte(tok)) == 1 {
			if s.ExpiresAt.IsZero() || now.Before(s.ExpiresAt) {
				matched = s
				found = true
			}
		}
	}
	return matched, found
}

func (p *Panel) handlePublicDirectLab(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/lab/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" || len(parts) > 2 {
		http.NotFound(w, r)
		return
	}
	token := parts[0]
	subPath := ""
	if len(parts) == 2 {
		subPath = parts[1]
	}

	sess, ok := p.findDirectLabByToken(token)
	if !ok {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		http.Error(w, "This temporary test link has expired or been stopped.", http.StatusNotFound)
		return
	}

	clientIP := clientIPFromRequest(r)
	basePrefix := "/lab/" + token
	subURL := "https://" + r.Host + basePrefix + "/sub"
	if sess.SubURL != "" {
		subURL = sess.SubURL
	}

	switch subPath {
	case "":
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		stCode, body, err := p.callServer(ctx, sess.ServerID, http.MethodGet, "/api/directlab/status", nil, overviewLimit)
		cancel()
		var live agent.DirectLabStatus
		if err == nil && stCode == http.StatusOK {
			_ = json.Unmarshal(body, &live)
		}
		if !live.Active {
			live.RemainingSec = max(0, int(time.Until(sess.ExpiresAt).Seconds()))
		}
		agent.RenderGuestLabPage(w, live, subURL, clientIP, r.URL.Query().Get("saved") == "1", basePrefix)

	case "sub", "sub-frag":
		isFrag := subPath == "sub-frag"
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		q := "/api/directlab/sub?token=" + url.QueryEscape(token) + "&client_ip=" + url.QueryEscape(clientIP)
		if isFrag {
			q += "&kind=frag"
		}
		stCode, body, err := p.callServer(ctx, sess.ServerID, http.MethodGet, q, nil, overviewLimit)
		cancel()
		if err != nil || (stCode != http.StatusOK && stCode != http.StatusNotFound) {
			http.Error(w, "Subscription temporarily unavailable.", http.StatusBadGateway)
			return
		}
		if stCode == http.StatusNotFound {
			http.NotFound(w, r)
			return
		}
		var rep struct {
			OK  bool   `json:"ok"`
			Sub string `json:"sub"`
		}
		if err := json.Unmarshal(body, &rep); err != nil || !rep.OK {
			http.Error(w, "Subscription expired.", http.StatusNotFound)
			return
		}
		if isFrag {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		profTitle := "Direct-Lab-" + sess.ServerName
		if isFrag {
			profTitle = "Direct-Lab-Fragment-" + sess.ServerName
		}
		titleB64 := base64.StdEncoding.EncodeToString([]byte(profTitle))
		w.Header().Set("Profile-Title", "base64:"+titleB64)
		w.Header().Set("Profile-Update-Interval", "1")
		_, _ = io.WriteString(w, rep.Sub)

	case "qr.svg", "qr-frag.svg":
		targetURL := subURL
		if subPath == "qr-frag.svg" {
			if sess.FragSubURL != "" {
				targetURL = sess.FragSubURL
			} else {
				targetURL = "https://" + r.Host + basePrefix + "/sub-frag"
			}
		}
		svg, err := agent.GenerateQRSVG(targetURL)
		if err != nil {
			http.Error(w, "qr generation failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		_, _ = io.WriteString(w, svg)

	case "speedtest":
		agent.ServeDirectLabSpeedTest(w, r)

	case "tag":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_ = r.ParseForm()
		lbl := strings.TrimSpace(r.FormValue("label"))
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		_, _ = p.callJSON(ctx, sess.ServerID, "/api/directlab/tag", map[string]string{
			"token":     token,
			"client_ip": clientIP,
			"label":     lbl,
		}, nil)
		cancel()
		http.Redirect(w, r, basePrefix+"?saved=1", http.StatusSeeOther)

	default:
		http.NotFound(w, r)
	}
}

func clientIPFromRequest(r *http.Request) string {
	if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
		return cf
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}
