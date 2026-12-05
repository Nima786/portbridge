package agent

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nima786/portbridge/internal/engine"
)

func TestGenerateQRSVG(t *testing.T) {
	cases := []string{
		"https://a.co/x",
		"https://cf-k7m2.wpadvise.com/lab/abc123def456ghi789/sub",
		"https://very-long-subdomain-for-version7-check.example.com:8443/lab/" + strings.Repeat("a1b2c3d4", 16) + "/sub",
	}
	for _, tc := range cases {
		svg, err := GenerateQRSVG(tc)
		if err != nil {
			t.Fatalf("GenerateQRSVG(%q): %v", tc, err)
		}
		if !strings.HasPrefix(svg, "<svg ") || !strings.Contains(svg, "<path ") || !strings.HasSuffix(svg, "</svg>") {
			t.Fatalf("unexpected SVG output for %q: %s", tc, svg[:min(len(svg), 120)])
		}
	}
	if _, err := GenerateQRSVG(""); err == nil {
		t.Fatalf("expected error for empty QR input")
	}
	if _, err := GenerateQRSVG(strings.Repeat("x", 300)); err == nil {
		t.Fatalf("expected error for oversized QR input")
	}
}

func TestPeekLabClientHelloSNI(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		tc := tls.Client(c1, &tls.Config{ServerName: "dl-aeza.example.com", InsecureSkipVerify: true})
		_ = tc.Handshake()
		_ = tc.Close()
	}()

	sni, raw, err := peekLabClientHelloSNI(c2)
	if err != nil {
		t.Fatalf("peekLabClientHelloSNI: %v", err)
	}
	if sni != "dl-aeza.example.com" {
		t.Fatalf("want SNI dl-aeza.example.com, got %q", sni)
	}
	if len(raw) < 40 || raw[0] != 0x16 {
		t.Fatalf("expected full TLS ClientHello record preserved, got %d bytes", len(raw))
	}
}

func TestDirectLabLifecycleTelemetryAndCertWipe(t *testing.T) {
	t.Cleanup(func() { StopDirectLab() })

	var capturedCfgPath string
	var capturedSBPath string
	var capturedWorkDir string
	restore := SetLabXrayStartForTest(func(_ context.Context, _ string, cfgPath string) (*exec.Cmd, error) {
		capturedCfgPath = cfgPath
		capturedWorkDir = filepath.Dir(cfgPath)
		return nil, nil
	})
	t.Cleanup(restore)
	restoreSB := SetLabSingBoxStartForTest(func(_ context.Context, _ string, cfgPath string) (*exec.Cmd, error) {
		capturedSBPath = cfgPath
		return nil, nil
	})
	t.Cleanup(restoreSB)

	// Generate an ephemeral test cert+key pair to verify it gets written and wiped cleanly.
	tmpCertDir := t.TempDir()
	_, err := engine.EnsureCert(filepath.Join(tmpCertDir, "c.pem"), filepath.Join(tmpCertDir, "k.pem"), "dl-test.example.com")
	if err != nil {
		t.Fatalf("EnsureCert: %v", err)
	}
	certBytes, _ := os.ReadFile(filepath.Join(tmpCertDir, "c.pem"))
	keyBytes, _ := os.ReadFile(filepath.Join(tmpCertDir, "k.pem"))

	confDir := t.TempDir()
	st, err := StartDirectLab(DirectLabStartRequest{
		SessionID:       "lab_test01",
		GuestToken:      "tok_guest_123456",
		ServerAddr:      "203.0.113.50",
		DirectDomain:    "dl-test.example.com",
		CDNDomain:       "cf-test.example.com",
		CleanCFIP:       "188.114.97.3",
		CertPEM:         string(certBytes),
		KeyPEM:          string(keyBytes),
		CertSource:      "letsencrypt-dns01",
		TTLSeconds:      1800,
		IncludeReality:  true,
		IncludeDirect:   true,
		IncludeCDN:      true,
		IncludePlain:    true,
		IncludeUDP:      true,
		IncludeFragment: true,
		IncludeNextGen:  true,
		RealitySNIs:     []string{"www.speedtest.net", "dl.google.com"},
	}, confDir)
	if err != nil {
		t.Fatalf("StartDirectLab: %v", err)
	}
	if !st.Active || st.SessionID != "lab_test01" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if len(st.Configs) < 37 {
		t.Fatalf("expected >= 37 generated test configs across all 3X-UI + Dual-Path + Fragment + Next-Gen groups, got %d", len(st.Configs))
	}
	if len(st.OpenUDPPorts) < 8 {
		t.Fatalf("expected >= 8 open UDP ports (4 mKCP + SS + 2 Hy2 + TUIC), got %v", st.OpenUDPPorts)
	}
	if st.PortHopRange != "31000-31099" || st.SingBoxVersion == "" {
		t.Fatalf("expected sing-box version and port hop range, got ver=%q hop=%q", st.SingBoxVersion, st.PortHopRange)
	}
	if !strings.HasPrefix(st.GuestURL, "https://cf-test.example.com") || !strings.HasSuffix(st.GuestURL, "/lab/tok_guest_123456") {
		t.Fatalf("expected GuestURL to prefer CF CDN domain, got %q", st.GuestURL)
	}
	if !strings.HasSuffix(st.FragSubURL, "/lab/tok_guest_123456/sub-frag") {
		t.Fatalf("expected FragSubURL populated, got %q", st.FragSubURL)
	}

	// Verify isolated xray.json contains inbounds + anti-abuse blackhole rules +
	// PROXY protocol passthrough + custom Reality SNIs + all 4 UDP mKCP headers +
	// Dual-Path & Fragment client emails.
	cfgRaw, err := os.ReadFile(capturedCfgPath)
	if err != nil {
		t.Fatalf("read generated xray.json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(cfgRaw, &parsed); err != nil {
		t.Fatalf("generated xray.json is invalid JSON: %v", err)
	}
	cfgText := string(cfgRaw)
	for _, want := range []string{
		`"bittorrent"`, `"blackhole"`,
		`"acceptProxyProtocol": true`, `"xver": 1`,
		`"www.speedtest.net"`, `"dl.google.com"`,
		`"network": "kcp"`, `"wireguard"`, `"dtls"`, `"wechat-video"`, `"srtp"`,
		`"tag": "xhttp-tls-hub"`,
		`"c02b-reality-xhttp-pktup"`, `"c09b-direct-tls-xhttp-pktup"`, `"c15b-cf-cdn-xhttp-pktup"`,
		`"c24-xhttp-dual-cf-direct"`, `"c25-xhttp-dual-direct-cf"`, `"c26-xhttp-dual-reality-split"`,
		`"c27-frag-direct-ws"`, `"c28-frag-direct-xhttp"`, `"c29-frag-cf-ws"`, `"c30-frag-cf-xhttp"`,
	} {
		if !strings.Contains(cfgText, want) {
			t.Fatalf("expected %s in generated xray.json", want)
		}
	}

	// Verify isolated singbox.json contains Hysteria2 (std + Salamander), TUIC v5, AnyTLS, and anti-abuse reject rules.
	sbRaw, err := os.ReadFile(capturedSBPath)
	if err != nil {
		t.Fatalf("read generated singbox.json: %v", err)
	}
	var sbParsed map[string]any
	if err := json.Unmarshal(sbRaw, &sbParsed); err != nil {
		t.Fatalf("generated singbox.json is invalid JSON: %v", err)
	}
	sbText := string(sbRaw)
	for _, want := range []string{
		`"hysteria2"`, `"salamander"`, `"tuic"`, `"anytls"`,
		`"ip_is_private": true`, `"bittorrent"`, `"reject"`,
	} {
		if !strings.Contains(sbText, want) {
			t.Fatalf("expected %s in generated singbox.json", want)
		}
	}

	// Verify ephemeral cert & key exist inside isolated workDir before stop.
	if _, err := os.Stat(filepath.Join(capturedWorkDir, "cert.pem")); err != nil {
		t.Fatalf("expected cert.pem in isolated workDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(capturedWorkDir, "key.pem")); err != nil {
		t.Fatalf("expected key.pem in isolated workDir: %v", err)
	}

	// Record a loopback port -> real tester IP mapping (as handleLabSNIConn does for XHTTP/gRPC),
	// then simulate Xray access.log + singbox.log traffic hits.
	directLabMu.Lock()
	activeLab.recordLocalPeerIP(49218, "163.53.146.21")
	directLabMu.Unlock()

	logEntry := "2026/12/04 18:40:01.123456 from 5.120.44.10:51234 accepted tcp:www.gstatic.com:443 [c01-reality-tcp -> direct] email: c01-reality-tcp\n" +
		"2026/12/04 18:40:02.456789 from 5.120.44.10:51235 accepted tcp:cp.cloudflare.com:443 [c06-direct-tls-ws -> direct] email: c06-direct-tls-ws\n" +
		"2026/12/04 18:40:03.789012 from 127.0.0.1:49218 accepted tcp:cp.cloudflare.com:443 [c02-reality-xhttp -> direct] email: c02b-reality-xhttp-pktup\n"
	if err := os.WriteFile(filepath.Join(capturedWorkDir, "access.log"), []byte(logEntry), 0o600); err != nil {
		t.Fatalf("write mock access.log: %v", err)
	}
	sbLogEntry := "+0000 2026-12-04 18:41:00 INFO [2996926240 0ms] inbound/hysteria2[c32-hy2-salamander-hop]: inbound connection from 198.51.100.77:54321\n" +
		"+0000 2026-12-04 18:41:00 INFO [2996926240 5ms] inbound/hysteria2[c32-hy2-salamander-hop]: [c32-hy2-salamander-hop] inbound connection to cp.cloudflare.com:443\n"
	if err := os.WriteFile(filepath.Join(capturedWorkDir, "singbox.log"), []byte(sbLogEntry), 0o600); err != nil {
		t.Fatalf("write mock singbox.log: %v", err)
	}

	// Test Guest Sub + Fragment JSON Sub + Visitor Tagging
	sub, ok := GetDirectLabSub("tok_guest_123456", "5.120.44.10")
	if !ok || sub == "" {
		t.Fatalf("GetDirectLabSub failed")
	}
	decodedSub, err := base64.StdEncoding.DecodeString(sub)
	if err != nil || !strings.Contains(string(decodedSub), "vless://") || !strings.Contains(string(decodedSub), "vmess://") || !strings.Contains(string(decodedSub), "trojan://") || !strings.Contains(string(decodedSub), "ss://") {
		t.Fatalf("decoded subscription missing expected protocols: %v", err)
	}
	for _, want := range []string{
		"@188.114.97.3:", "mode=packet-up", "encryption=none&type=kcp&security=none&headerType=wireguard",
		"sni=www.speedtest.net", "mode=stream-up", "downloadSettings",
		"fragment=10-20%2C10-20%2Ctlshello",
		"hy2://", "obfs=salamander", "mport=31000-31099", "tuic://", "anytls://",
	} {
		if !strings.Contains(string(decodedSub), want) {
			t.Fatalf("expected %q in decoded subscription URIs", want)
		}
	}
	if strings.Contains(string(decodedSub), "stream-down") {
		t.Fatalf("downloadSettings must use mode=auto, not invalid mode=stream-down")
	}
	if strings.Contains(string(decodedSub), "dialerProxy") {
		t.Fatalf("main base64 URI subscription must not mix raw Fragment JSON lines")
	}
	if lines := strings.Split(strings.TrimSpace(string(decodedSub)), "\n"); len(lines) != len(st.Configs) {
		t.Fatalf("expected all %d configs inside single main subscription link, got %d lines", len(st.Configs), len(lines))
	}
	fragJSON, ok := GetDirectLabFragSub("tok_guest_123456", "5.120.44.10")
	if !ok || fragJSON == "" {
		t.Fatalf("GetDirectLabFragSub failed")
	}
	var fragArr []map[string]any
	if err := json.Unmarshal([]byte(fragJSON), &fragArr); err != nil || len(fragArr) != 4 {
		t.Fatalf("expected 4 JSON profiles in sub-frag, err=%v len=%d", err, len(fragArr))
	}
	if !strings.Contains(fragJSON, `"tlshello"`) || !strings.Contains(fragJSON, `"dialerProxy": "fragment-out"`) {
		t.Fatalf("expected tlshello + dialerProxy in fragment JSON subscription")
	}
	if _, ok := GetDirectLabSub("wrong-token", "5.120.44.10"); ok {
		t.Fatalf("wrong guest token must be rejected")
	}
	if !TagDirectLabVisitor("tok_guest_123456", "5.120.44.10", "Shiraz - MTN") {
		t.Fatalf("TagDirectLabVisitor failed")
	}

	// Simulate shared-SNI handshakes on the Direct TLS hub: since c06-direct-tls-ws
	// passed traffic, untested sibling c27-frag-direct-ws must stay "untested",
	// NOT falsely report "handshake_only".
	directLabMu.Lock()
	if rt := activeLab.byID["c27-frag-direct-ws"]; rt != nil {
		rt.handshakes.Add(50)
	}
	directLabMu.Unlock()

	// Verify live status reflects Xray + sing-box working hits, translated XHTTP real IP, and visitor label.
	live := GetDirectLabStatus()
	working := map[string]DirectLabConfigItem{}
	byStatusID := map[string]DirectLabConfigItem{}
	for _, c := range live.Configs {
		byStatusID[c.ID] = c
		if c.Status == "working" {
			working[c.ID] = c
		}
	}
	if fragItem := byStatusID["c27-frag-direct-ws"]; fragItem.Status != "untested" {
		t.Fatalf("expected untested sibling c27-frag-direct-ws to remain 'untested' when c06 worked on same SNI, got %q", fragItem.Status)
	}
	if _, ok := working["c01-reality-tcp"]; !ok {
		t.Fatalf("expected c01-reality-tcp working, got %+v", working)
	}
	if _, ok := working["c06-direct-tls-ws"]; !ok {
		t.Fatalf("expected c06-direct-tls-ws working, got %+v", working)
	}
	pkt, ok := working["c02b-reality-xhttp-pktup"]
	if !ok || len(pkt.UniqueIPs) != 1 || pkt.UniqueIPs[0] != "163.53.146.21" {
		t.Fatalf("expected c02b-reality-xhttp-pktup working with resolved real IP 163.53.146.21, got %+v", pkt)
	}
	hy2, ok := working["c32-hy2-salamander-hop"]
	if !ok || len(hy2.UniqueIPs) != 1 || hy2.UniqueIPs[0] != "198.51.100.77" {
		t.Fatalf("expected c32-hy2-salamander-hop working with sing-box IP 198.51.100.77, got %+v", hy2)
	}
	if len(working) != 4 {
		t.Fatalf("expected exactly 4 working configs, got %d", len(working))
	}
	if len(live.Visitors) != 3 || live.Visitors[0].IP != "5.120.44.10" || live.Visitors[0].Label != "Shiraz - MTN" || live.Visitors[0].SubFetches != 2 {
		t.Fatalf("unexpected visitors: %+v", live.Visitors)
	}

	// Verify Decoy Website + Guest Page + Fragment sub/QR via guestHandler.
	directLabMu.Lock()
	gh := activeLab.guestHandler()
	directLabMu.Unlock()

	recHome := httptest.NewRecorder()
	gh.ServeHTTP(recHome, httptest.NewRequest(http.MethodGet, "https://dl-test.example.com/", nil))
	if recHome.Code != http.StatusOK || !strings.Contains(recHome.Body.String(), "CloudMetric") {
		t.Fatalf("decoy website failed: %d", recHome.Code)
	}
	recGuest := httptest.NewRecorder()
	gh.ServeHTTP(recGuest, httptest.NewRequest(http.MethodGet, "https://dl-test.example.com/lab/tok_guest_123456", nil))
	if recGuest.Code != http.StatusOK || !strings.Contains(recGuest.Body.String(), "Direct Network Compatibility Test") || !strings.Contains(recGuest.Body.String(), "Raw Xray JSON Fragment Subscription") {
		t.Fatalf("guest page missing expected content: %d", recGuest.Code)
	}
	recFrag := httptest.NewRecorder()
	gh.ServeHTTP(recFrag, httptest.NewRequest(http.MethodGet, "https://dl-test.example.com/lab/tok_guest_123456/sub-frag", nil))
	if recFrag.Code != http.StatusOK || !strings.Contains(recFrag.Body.String(), `"tlshello"`) {
		t.Fatalf("guest /sub-frag failed: %d", recFrag.Code)
	}
	recFragQR := httptest.NewRecorder()
	gh.ServeHTTP(recFragQR, httptest.NewRequest(http.MethodGet, "https://dl-test.example.com/lab/tok_guest_123456/qr-frag.svg", nil))
	if recFragQR.Code != http.StatusOK || !strings.HasPrefix(recFragQR.Body.String(), "<svg ") {
		t.Fatalf("guest /qr-frag.svg failed: %d", recFragQR.Code)
	}

	// StopDirectLab must wipe the entire temporary workDir (including cert.pem and key.pem!).
	if !StopDirectLab() {
		t.Fatalf("StopDirectLab returned false")
	}
	if _, err := os.Stat(capturedWorkDir); !os.IsNotExist(err) {
		t.Fatalf("expected workDir %s to be completely wiped on stop, err=%v", capturedWorkDir, err)
	}
	if GetDirectLabStatus().Active {
		t.Fatalf("expected lab inactive after StopDirectLab")
	}
}

func TestXrayMKCPLegacyVersionGate(t *testing.T) {
	cases := []struct {
		ver  string
		want bool
	}{
		{"", false},
		{"1.8.24", false},
		{"25.1.1", false},
		{"26.6.0", false},
		{"26.6.1", true},
		{"26.10.21", true},
		{"27.0.0", true},
	}
	for _, tc := range cases {
		if got := xrayUsesMKCPLegacyFinalMask(tc.ver); got != tc.want {
			t.Fatalf("xrayUsesMKCPLegacyFinalMask(%q) = %v, want %v", tc.ver, got, tc.want)
		}
	}
}

func TestExtractXrayFromZip(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "xray.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w1, err := zw.Create("geoip.dat")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w1.Write([]byte("not-xray"))
	w2, err := zw.Create("xray")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.Write([]byte("#!/bin/sh\necho Xray 26.11.9\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(dir, "extracted-xray")
	if err := extractXrayFromZip(zipPath, dest); err != nil {
		t.Fatalf("extractXrayFromZip: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !strings.Contains(string(got), "Xray 26.11.9") {
		t.Fatalf("unexpected extracted binary: %q err=%v", string(got), err)
	}

	// Empty zip without xray binary must return a clear error.
	badZip := filepath.Join(dir, "bad.zip")
	bf, _ := os.Create(badZip)
	bzw := zip.NewWriter(bf)
	bw, _ := bzw.Create("README.md")
	_, _ = bw.Write([]byte("hello"))
	_ = bzw.Close()
	_ = bf.Close()
	if err := extractXrayFromZip(badZip, filepath.Join(dir, "none")); err == nil {
		t.Fatalf("expected error when xray binary is missing from zip")
	}
}

func TestLabProxyProtoListenerAndSNIForward(t *testing.T) {
	// 1. Verify labProxyProtoListener extracts real client IP from PROXY v1 AND
	// falls through cleanly for direct HTTP connections without PROXY headers.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ppLn := newLabProxyProtoListener(rawLn)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, realClientIP(r))
		}),
	}
	go func() { _ = srv.Serve(ppLn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ppLn.Close()
	})

	// 1a. Connection with PROXY v1 header -> sees 163.53.146.21
	c1, err := net.DialTimeout("tcp", rawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_, err = fmt.Fprintf(c1, "PROXY TCP4 163.53.146.21 1.2.3.4 54321 443\r\nGET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	resp1, err := http.ReadResponse(bufio.NewReader(c1), nil)
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if string(body1) != "163.53.146.21" {
		t.Fatalf("expected realClientIP 163.53.146.21 via PROXY v1, got %q", string(body1))
	}

	// 1b. Direct plain HTTP connection without PROXY header -> falls through cleanly
	resp2, err := http.Get("http://" + rawLn.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(body2) != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 without PROXY header, got %q", string(body2))
	}

	// 2. Verify handleLabSNIConn prepends PROXY v1 header when proxyProto=true AND records onPeer.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()

	gotBackend := make(chan string, 1)
	go func() {
		bc, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer bc.Close()
		_ = bc.SetReadDeadline(time.Now().Add(2 * time.Second))
		br := bufio.NewReader(bc)
		line, _ := br.ReadString('\n')
		gotBackend <- line
	}()

	muxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer muxLn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gotPeer := make(chan string, 1)
	routes := map[string]*labSNITarget{
		"dl-test.example.com": {addr: backendLn.Addr().String(), proxyProto: true},
	}
	go serveLabSNIMux(ctx, muxLn, routes, nil, func(localPort int, peerIP string) {
		if localPort > 0 {
			gotPeer <- peerIP
		}
	})

	go func() {
		tc, derr := net.DialTimeout("tcp", muxLn.Addr().String(), 2*time.Second)
		if derr != nil {
			return
		}
		defer tc.Close()
		tlsc := tls.Client(tc, &tls.Config{ServerName: "dl-test.example.com", InsecureSkipVerify: true})
		_ = tlsc.SetDeadline(time.Now().Add(1 * time.Second))
		_ = tlsc.Handshake()
	}()

	select {
	case line := <-gotBackend:
		if !strings.HasPrefix(line, "PROXY TCP4 127.0.0.1 127.0.0.1 ") {
			t.Fatalf("expected PROXY TCP4 header sent to backend, got %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for SNI mux PROXY header")
	}
	select {
	case ip := <-gotPeer:
		if ip != "127.0.0.1" {
			t.Fatalf("expected peer IP 127.0.0.1, got %q", ip)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for onPeer callback")
	}
}

func TestDirectLabPerIPStatsExtendIPv6AndDeployJSON(t *testing.T) {
	restoreXR := SetLabXrayStartForTest(func(_ context.Context, _, _ string) (*exec.Cmd, error) {
		return nil, nil
	})
	defer restoreXR()
	restoreSB := SetLabSingBoxStartForTest(func(_ context.Context, _, _ string) (*exec.Cmd, error) {
		return nil, nil
	})
	defer restoreSB()
	defer StopDirectLab()

	st, err := StartDirectLab(DirectLabStartRequest{
		SessionID:       "lab_v6stats",
		GuestToken:      "tok_v6stats_123456",
		ServerAddr:      "198.51.100.10",
		ServerIPv6:      "2001:db8::42",
		DirectDomain:    "dl-v6.example.com",
		CDNDomain:       "cf-v6.example.com",
		TTLSeconds:      1800,
		IncludeReality:  true,
		IncludeDirect:   true,
		IncludeCDN:      true,
		IncludePlain:    true,
		IncludeUDP:      true,
		IncludeFragment: true,
		IncludeNextGen:  true,
		IncludeIPv6:     true,
	}, t.TempDir())
	if err != nil {
		t.Fatalf("StartDirectLab: %v", err)
	}
	if st.ServerIPv6 != "2001:db8::42" {
		t.Fatalf("expected ServerIPv6=2001:db8::42, got %q", st.ServerIPv6)
	}

	// Verify ONLY the 4 focused IPv6 configs were added, and every config has valid DeployJSON.
	ipv6IDs := map[string]bool{}
	for _, c := range st.Configs {
		if c.Category == "ipv6" {
			ipv6IDs[c.ID] = true
			if !strings.Contains(c.URI, "[2001:db8::42]") {
				t.Fatalf("IPv6 config %s URI missing bracketed IPv6: %s", c.ID, c.URI)
			}
		}
		if c.DeployTarget != "3x-ui" && c.DeployTarget != "sing-box" {
			t.Fatalf("config %s missing valid DeployTarget: %q", c.ID, c.DeployTarget)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(c.DeployJSON), &parsed); err != nil {
			t.Fatalf("config %s invalid DeployJSON: %v", c.ID, err)
		}
		if c.DeployTarget == "3x-ui" && strings.Contains(c.DeployJSON, "acceptProxyProtocol") {
			t.Fatalf("config %s 3X-UI DeployJSON leaked internal acceptProxyProtocol", c.ID)
		}
	}
	for _, want := range []string{"c35-ipv6-reality-vision", "c36-ipv6-reality-xhttp", "c37-ipv6-direct-xhttp", "c38-ipv6-hy2"} {
		if !ipv6IDs[want] {
			t.Fatalf("missing expected focused IPv6 config %s (got %v)", want, ipv6IDs)
		}
	}
	if len(ipv6IDs) != 4 {
		t.Fatalf("expected exactly 4 focused IPv6 configs, got %d (%v)", len(ipv6IDs), ipv6IDs)
	}

	// Simulate multi-ISP hits in Xray access.log and singbox.log -> verify HitsByIP per IP.
	directLabMu.Lock()
	inst := activeLab
	directLabMu.Unlock()
	if inst == nil {
		t.Fatalf("expected activeLab")
	}
	xrayLines := strings.Join([]string{
		"2026/12/05 00:10:01 from 5.120.1.1:50001 accepted tcp:1.1.1.1:443 [c01-reality-tcp -> direct] email: c01-reality-tcp",
		"2026/12/05 00:10:02 from 5.120.1.1:50002 accepted tcp:1.1.1.1:443 [c01-reality-tcp -> direct] email: c01-reality-tcp",
		"2026/12/05 00:10:03 from 188.208.2.2:50003 accepted tcp:1.1.1.1:443 [c01-reality-tcp -> direct] email: c01-reality-tcp",
	}, "\n") + "\n"
	if err := os.WriteFile(inst.accessLog, []byte(xrayLines), 0o600); err != nil {
		t.Fatal(err)
	}
	sbLines := strings.Join([]string{
		"+0000 2026-12-05 00:10:05 INFO [101 0ms] inbound/hysteria2[c31-hy2-std]: inbound connection from 5.120.1.1:43210",
		"+0000 2026-12-05 00:10:05 INFO [101 0ms] inbound/hysteria2[c31-hy2-std]: [c31-hy2-std] inbound connection to 1.1.1.1:443",
		"+0000 2026-12-05 00:10:06 INFO [102 0ms] inbound/hysteria2[c31-hy2-std]: inbound connection from [2001:db8::99]:43211",
		"+0000 2026-12-05 00:10:06 INFO [102 0ms] inbound/hysteria2[c31-hy2-std]: [c38-ipv6-hy2] inbound connection to 1.1.1.1:443",
	}, "\n") + "\n"
	if err := os.WriteFile(inst.singboxLog, []byte(sbLines), 0o600); err != nil {
		t.Fatal(err)
	}

	snap := GetDirectLabStatus()
	byID := map[string]DirectLabConfigItem{}
	for _, c := range snap.Configs {
		byID[c.ID] = c
	}
	if byID["c01-reality-tcp"].HitsByIP["5.120.1.1"] != 2 || byID["c01-reality-tcp"].HitsByIP["188.208.2.2"] != 1 {
		t.Fatalf("unexpected c01 HitsByIP: %+v", byID["c01-reality-tcp"].HitsByIP)
	}
	if byID["c31-hy2-std"].HitsByIP["5.120.1.1"] != 1 || byID["c38-ipv6-hy2"].HitsByIP["2001:db8::99"] != 1 {
		t.Fatalf("unexpected sing-box HitsByIP: hy2=%+v hy2v6=%+v", byID["c31-hy2-std"].HitsByIP, byID["c38-ipv6-hy2"].HitsByIP)
	}

	// Verify Xray statsquery JSON parsing (user>>> and inbound>>> fallback).
	up, dn := parseXrayStatsQueryJSON([]byte(`{
		"stat": [
			{"name": "user>>>c01-reality-tcp>>>traffic>>>uplink", "value": "120000"},
			{"name": "user>>>c01-reality-tcp>>>traffic>>>downlink", "value": "5242880"},
			{"name": "inbound>>>c19-ss2022>>>traffic>>>downlink", "value": "600000"}
		]
	}`))
	if up["c01-reality-tcp"] != 120000 || dn["c01-reality-tcp"] != 5242880 || dn["c19-ss2022"] != 600000 {
		t.Fatalf("unexpected statsquery parse: up=%+v dn=%+v", up, dn)
	}

	// Verify ExtendDirectLab extends RemainingSec without stopping.
	beforeRem := snap.RemainingSec
	ext, err := ExtendDirectLab("lab_v6stats", 1800)
	if err != nil {
		t.Fatalf("ExtendDirectLab: %v", err)
	}
	if !ext.Active || ext.RemainingSec < beforeRem+1700 {
		t.Fatalf("expected RemainingSec to increase by ~1800s: before=%d after=%d", beforeRem, ext.RemainingSec)
	}

	// Verify 5 MiB anti-throttling speedtest payload.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/lab/tok_v6stats_123456/speedtest", nil)
	ServeDirectLabSpeedTest(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != 5*1024*1024 {
		t.Fatalf("speedtest response = HTTP %d, %d bytes, want 200 & 5242880", rec.Code, rec.Body.Len())
	}
}

func TestPushInboundTo3XUI(t *testing.T) {
	var gotInbound map[string]any
	var gotCookie bool
	mock3XUI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/mypanel/login":
			_ = r.ParseForm()
			if r.FormValue("username") != "admin" || r.FormValue("password") != "secret123" || r.FormValue("twoFactorCode") != "123456" {
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "msg": "bad credentials"})
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "3x-ui", Value: "session_ok", Path: "/"})
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "msg": "ok"})
		case "/mypanel/panel/api/inbounds/add":
			if c, err := r.Cookie("3x-ui"); err == nil && c.Value == "session_ok" {
				gotCookie = true
			}
			_ = json.NewDecoder(r.Body).Decode(&gotInbound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"msg":     "created",
				"obj":     map[string]any{"id": 42, "remark": gotInbound["remark"], "port": gotInbound["port"]},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mock3XUI.Close()

	origUUID := labNewUUID()
	origPriv, origPub, _ := labNewRealityKeyPair()
	origJSON := build3XUIInboundJSON("01-Reality", 2053, "vless",
		map[string]any{"clients": []map[string]any{{"id": origUUID, "flow": "xtls-rprx-vision"}}, "decryption": "none"},
		buildReality3XUIStreamSettings("tcp", "www.samsung.com", "", "", origPriv, origPub, "abcd1234"))

	res, err := PushInboundTo3XUI(context.Background(), Push3XUIRequest{
		PanelURL:      mock3XUI.URL + "/mypanel",
		Username:      "admin",
		Password:      "secret123",
		TwoFactorCode: "123456",
		AllowInsecure: true,
		InboundJSON:   origJSON,
		Remark:        "Prod-Reality",
		Port:          8443,
		FreshCreds:    true,
	})
	if err != nil {
		t.Fatalf("PushInboundTo3XUI: %v", err)
	}
	if !res.OK || res.InboundID != 42 || res.Remark != "Prod-Reality" || res.Port != 8443 || !gotCookie {
		t.Fatalf("unexpected push result: %+v cookie=%v", res, gotCookie)
	}
	settingsStr, _ := gotInbound["settings"].(string)
	streamStr, _ := gotInbound["streamSettings"].(string)
	if strings.Contains(settingsStr, origUUID) {
		t.Fatalf("expected FreshCreds=true to rotate client UUID")
	}
	if strings.Contains(streamStr, origPriv) || strings.Contains(streamStr, origPub) {
		t.Fatalf("expected FreshCreds=true to rotate Reality keypair")
	}
}

func TestDirectLabGeoIPEnrichmentAndCloudflareRealIP(t *testing.T) {
	// 1. Verify Xray from-token parser across IPv4, bracketed/unbracketed IPv6, :0, and bare IPs.
	cases := []struct {
		tok      string
		wantIP   string
		wantPort int
	}{
		{"tcp:163.53.146.21:54321", "163.53.146.21", 54321},
		{"163.53.146.21:0", "163.53.146.21", 0},
		{"163.53.146.21", "163.53.146.21", 0},
		{"[2401:d002:9c04:9400:e5d7:420a:263a:23e8]:0", "2401:d002:9c04:9400:e5d7:420a:263a:23e8", 0},
		{"tcp:[2401:d002::1]:443", "2401:d002::1", 443},
		{"2401:d002:9c04:9400:e5d7:420a:263a:23e8:0", "2401:d002:9c04:9400:e5d7:420a:263a:23e8", 0},
		{"2401:d002:9c04::1", "2401:d002:9c04::1", 0},
	}
	for _, tc := range cases {
		ip, port := parseXrayFromToken(tc.tok)
		if ip != tc.wantIP || port != tc.wantPort {
			t.Fatalf("parseXrayFromToken(%q) = (%q, %d), want (%q, %d)", tc.tok, ip, port, tc.wantIP, tc.wantPort)
		}
	}

	// 2. Verify Cloudflare edge CIDR detection vs real tester IPs.
	for _, cfIP := range []string{"162.158.168.156", "104.22.127.4", "172.68.210.70", "108.162.249.34", "2606:4700::1111"} {
		if !isCloudflareEdgeIP(cfIP) {
			t.Fatalf("expected %s to be detected as Cloudflare edge IP", cfIP)
		}
	}
	for _, userIP := range []string{"163.53.146.21", "5.120.1.1", "2401:d002:9c04:9400:e5d7:420a:263a:23e8"} {
		if isCloudflareEdgeIP(userIP) {
			t.Fatalf("did not expect %s to match Cloudflare edge ranges", userIP)
		}
	}

	// 3. Verify Iranian & global ISP normalization.
	if got := normalizeLabISPName("AS44244", "Iran Cell Service", ""); got != "Irancell (MTN)" {
		t.Fatalf("AS44244 got %q", got)
	}
	if got := normalizeLabISPName("AS197207", "Mobile Communication Company of Iran PLC", ""); got != "MCI (Hamrah-e-Aval)" {
		t.Fatalf("AS197207 got %q", got)
	}
	if got := normalizeLabISPName("AS38195", "SUPERLOOP AUSTRALIA PTY LTD", ""); got != "Superloop Australia" {
		t.Fatalf("AS38195 got %q", got)
	}

	// 4. Verify xraySupportsTrustedXFF version gating.
	if !xraySupportsTrustedXFF("26.10.21") || !xraySupportsTrustedXFF("25.12.8") {
		t.Fatalf("expected >= 25.12.8 to support trustedXForwardedFor")
	}
	if xraySupportsTrustedXFF("25.10.15") || xraySupportsTrustedXFF("1.8.24") || xraySupportsTrustedXFF("") {
		t.Fatalf("expected < 25.12.8 to skip trustedXForwardedFor")
	}

	// 5. Verify live lab config includes trustedXForwardedFor on CDN inbounds and
	//    enriches BOTH guest visitors AND traffic-only IPs with ISP/City/Country.
	restoreXR := SetLabXrayStartForTest(func(_ context.Context, _, _ string) (*exec.Cmd, error) {
		return nil, nil
	})
	defer restoreXR()
	directLabMu.Lock()
	labXrayEnsure = func(_ context.Context, _ string) (string, string, error) {
		return "xray", "26.10.21", nil
	}
	directLabMu.Unlock()
	defer StopDirectLab()

	labGeoMu.Lock()
	origHook := labGeoLookupFunc
	labGeoCache = map[string]labIPGeo{}
	labGeoPending = map[string]bool{}
	labGeoLookupFunc = func(_ context.Context, ip string) (labIPGeo, error) {
		switch ip {
		case "5.120.1.1":
			return labIPGeo{ISP: normalizeLabISPName("AS44244", "MTN Irancell", ""), ASN: "AS44244", City: "Tehran", Country: "Iran", CountryCode: "IR"}, nil
		case "163.53.146.21":
			return labIPGeo{ISP: "Superloop", ASN: "AS38195", City: "Sydney", Country: "Australia", CountryCode: "AU"}, nil
		default:
			return labIPGeo{}, fmt.Errorf("unknown test IP %s", ip)
		}
	}
	labGeoMu.Unlock()
	t.Cleanup(func() {
		labGeoMu.Lock()
		labGeoLookupFunc = origHook
		labGeoCache = map[string]labIPGeo{}
		labGeoPending = map[string]bool{}
		labGeoMu.Unlock()
	})

	_, err := StartDirectLab(DirectLabStartRequest{
		SessionID:      "lab_geo01",
		GuestToken:     "tok_geo01_123456",
		ServerAddr:     "127.0.0.1",
		DirectDomain:   "dl-geo.example.com",
		CDNDomain:      "cf-geo.example.com",
		TTLSeconds:     1800,
		IncludeReality: true,
		IncludeDirect:  true,
		IncludeCDN:     true,
	}, t.TempDir())
	if err != nil {
		t.Fatalf("StartDirectLab: %v", err)
	}

	directLabMu.Lock()
	inst := activeLab
	directLabMu.Unlock()

	// Check generated xray.json contains trustedXForwardedFor on CDN inbounds.
	xrRaw, err := os.ReadFile(filepath.Join(filepath.Dir(inst.accessLog), "xray.json"))
	if err != nil {
		t.Fatalf("read xray.json: %v", err)
	}
	if !strings.Contains(string(xrRaw), `"trustedXForwardedFor"`) || !strings.Contains(string(xrRaw), `"CF-Connecting-IP"`) {
		t.Fatalf("expected xray.json to configure sockopt.trustedXForwardedFor for Cloudflare CDN inbounds")
	}

	// Simulate: 5.120.1.1 fetched subscription, 163.53.146.21 hit Xray directly (including XFF :0 format),
	// and 162.158.168.156 hit as a Cloudflare edge IP.
	inst.recordVisitor("5.120.1.1", "", true)
	fakeLog := "2026/12/05 02:00:01 from tcp:5.120.1.1:0 accepted tcp:1.1.1.1:443 email: c12-cf-cdn-ws\n" +
		"2026/12/05 02:00:02 from 163.53.146.21:51234 accepted tcp:1.1.1.1:443 email: c01-reality-tcp\n" +
		"2026/12/05 02:00:03 from 162.158.168.156:44123 accepted tcp:1.1.1.1:443 email: c15-cf-cdn-grpc\n"
	if err := os.WriteFile(inst.accessLog, []byte(fakeLog), 0o600); err != nil {
		t.Fatalf("write accessLog: %v", err)
	}

	// Trigger initial snapshot (enqueues lookups for traffic-only IPs) and wait briefly for background cache fill.
	_ = GetDirectLabStatusOpts("")
	deadline := time.Now().Add(2 * time.Second)
	var snap DirectLabStatus
	for time.Now().Before(deadline) {
		snap = GetDirectLabStatusOpts("")
		var gotIR, gotAU, gotCF bool
		for _, v := range snap.Visitors {
			if v.IP == "5.120.1.1" && v.ISP == "Irancell (MTN)" && v.City == "Tehran" && v.CountryCode == "IR" {
				gotIR = true
			}
			if v.IP == "163.53.146.21" && v.ISP == "Superloop" && v.City == "Sydney" && v.CountryCode == "AU" {
				gotAU = true
			}
			if v.IP == "162.158.168.156" && v.IsCDN && v.ASN == "AS13335" {
				gotCF = true
			}
		}
		if gotIR && gotAU && gotCF {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(snap.Visitors) < 3 {
		t.Fatalf("expected >= 3 enriched visitors, got %+v", snap.Visitors)
	}
	// Cloudflare edge IP must be sorted last.
	if !snap.Visitors[len(snap.Visitors)-1].IsCDN {
		t.Fatalf("expected CDN proxy visitor sorted last, got %+v", snap.Visitors)
	}
	// Check Guest Page renders detected ISP pill.
	rec := httptest.NewRecorder()
	RenderGuestLabPage(rec, snap, "https://cf-geo.example.com/lab/tok_geo01_123456/sub", "5.120.1.1", false, "/lab/tok_geo01_123456")
	if !strings.Contains(rec.Body.String(), "Network: Irancell (MTN) · Tehran, IR") {
		t.Fatalf("expected guest page to render detected network pill, body snippet: %s", rec.Body.String()[:600])
	}
}

func TestDirectLabFirewalldRuntimeLifecycle(t *testing.T) {
	origExec := labFirewallExec
	origLook := labFirewallLookPath
	t.Cleanup(func() {
		labFirewallExec = origExec
		labFirewallLookPath = origLook
	})

	preExisting := map[string]bool{"443/tcp": true, "80/tcp": true}
	var added, removed []string
	labFirewallLookPath = func(bin string) (string, error) {
		if bin == "firewall-cmd" {
			return "/usr/bin/firewall-cmd", nil
		}
		return "", fmt.Errorf("not found: %s", bin)
	}
	labFirewallExec = func(name string, args ...string) (string, error) {
		if name != "firewall-cmd" || len(args) == 0 {
			return "", fmt.Errorf("unexpected cmd %s %v", name, args)
		}
		for _, a := range args {
			if a == "--permanent" {
				t.Fatalf("lab firewalld must be runtime-only, never --permanent: %v", args)
			}
		}
		switch {
		case args[0] == "--state":
			return "running", nil
		case strings.HasPrefix(args[0], "--query-port="):
			spec := strings.TrimPrefix(args[0], "--query-port=")
			if preExisting[spec] {
				return "yes", nil
			}
			return "no", fmt.Errorf("exit status 1")
		case strings.HasPrefix(args[0], "--add-port="):
			added = append(added, strings.TrimPrefix(args[0], "--add-port="))
			return "success", nil
		case strings.HasPrefix(args[0], "--remove-port="):
			removed = append(removed, strings.TrimPrefix(args[0], "--remove-port="))
			return "success", nil
		default:
			return "", fmt.Errorf("unexpected args: %v", args)
		}
	}

	confDir := t.TempDir()
	labFirewalldOpenSpecs(confDir, "lab_fw1", []string{"443/tcp", "8443/tcp", "2053/tcp", "24500/udp", "31000-31099/udp"})
	if strings.Join(added, ",") != "8443/tcp,2053/tcp,24500/udp,31000-31099/udp" {
		t.Fatalf("unexpected firewalld added ports: %v", added)
	}

	labFirewalldCloseSession(confDir, "lab_fw1")
	if strings.Join(removed, ",") != "8443/tcp,2053/tcp,24500/udp,31000-31099/udp" {
		t.Fatalf("unexpected firewalld removed ports: %v", removed)
	}
	if _, err := os.Stat(labFirewalldTrackFile(confDir, "lab_fw1")); !os.IsNotExist(err) {
		t.Fatalf("expected track file to be removed after close")
	}

	// Verify sweep removes stale crash-leftover runtime ports.
	added, removed = nil, nil
	labFirewalldOpenSpecs(confDir, "lab_stale", []string{"2083/tcp", "24510/udp"})
	labFirewalldSweepAll(confDir)
	if strings.Join(removed, ",") != "2083/tcp,24510/udp" {
		t.Fatalf("unexpected firewalld swept ports: %v", removed)
	}
}
