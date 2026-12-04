package agent

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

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
	var capturedWorkDir string
	restore := SetLabXrayStartForTest(func(_ context.Context, _ string, cfgPath string) (*exec.Cmd, error) {
		capturedCfgPath = cfgPath
		capturedWorkDir = filepath.Dir(cfgPath)
		return nil, nil
	})
	t.Cleanup(restore)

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
		SessionID:      "lab_test01",
		GuestToken:     "tok_guest_123456",
		ServerAddr:     "203.0.113.50",
		DirectDomain:   "dl-test.example.com",
		CDNDomain:      "cf-test.example.com",
		CleanCFIP:      "188.114.97.3",
		CertPEM:        string(certBytes),
		KeyPEM:         string(keyBytes),
		CertSource:     "letsencrypt-dns01",
		TTLSeconds:     1800,
		IncludeReality: true,
		IncludeDirect:  true,
		IncludeCDN:     true,
		IncludePlain:   true,
	}, confDir)
	if err != nil {
		t.Fatalf("StartDirectLab: %v", err)
	}
	if !st.Active || st.SessionID != "lab_test01" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if len(st.Configs) < 16 {
		t.Fatalf("expected >= 16 generated test configs across all 4 groups, got %d", len(st.Configs))
	}
	if !strings.HasPrefix(st.GuestURL, "https://cf-test.example.com") || !strings.HasSuffix(st.GuestURL, "/lab/tok_guest_123456") {
		t.Fatalf("expected GuestURL to prefer CF CDN domain, got %q", st.GuestURL)
	}

	// Verify isolated xray.json contains inbounds + anti-abuse blackhole rules.
	cfgRaw, err := os.ReadFile(capturedCfgPath)
	if err != nil {
		t.Fatalf("read generated xray.json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(cfgRaw, &parsed); err != nil {
		t.Fatalf("generated xray.json is invalid JSON: %v", err)
	}
	if !strings.Contains(string(cfgRaw), `"bittorrent"`) || !strings.Contains(string(cfgRaw), `"blackhole"`) {
		t.Fatalf("expected anti-abuse routing rules in xray.json")
	}

	// Verify ephemeral cert & key exist inside isolated workDir before stop.
	if _, err := os.Stat(filepath.Join(capturedWorkDir, "cert.pem")); err != nil {
		t.Fatalf("expected cert.pem in isolated workDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(capturedWorkDir, "key.pem")); err != nil {
		t.Fatalf("expected key.pem in isolated workDir: %v", err)
	}

	// Simulate Xray access.log traffic hits for two specific configs.
	logEntry := "2026/12/04 18:40:01.123456 from 5.120.44.10:51234 accepted tcp:www.gstatic.com:443 [c01-reality-tcp -> direct] email: c01-reality-tcp\n" +
		"2026/12/04 18:40:02.456789 from 5.120.44.10:51235 accepted tcp:cp.cloudflare.com:443 [c06-direct-tls-ws -> direct] email: c06-direct-tls-ws\n"
	if err := os.WriteFile(filepath.Join(capturedWorkDir, "access.log"), []byte(logEntry), 0o600); err != nil {
		t.Fatalf("write mock access.log: %v", err)
	}

	// Test Guest Sub + Visitor Tagging
	sub, ok := GetDirectLabSub("tok_guest_123456", "5.120.44.10")
	if !ok || sub == "" {
		t.Fatalf("GetDirectLabSub failed")
	}
	decodedSub, err := base64.StdEncoding.DecodeString(sub)
	if err != nil || !strings.Contains(string(decodedSub), "vless://") || !strings.Contains(string(decodedSub), "vmess://") || !strings.Contains(string(decodedSub), "trojan://") || !strings.Contains(string(decodedSub), "ss://") {
		t.Fatalf("decoded subscription missing expected protocols: %v", err)
	}
	if !strings.Contains(string(decodedSub), "@188.114.97.3:") {
		t.Fatalf("expected Clean CF IP override in CF CDN URIs")
	}
	if _, ok := GetDirectLabSub("wrong-token", "5.120.44.10"); ok {
		t.Fatalf("wrong guest token must be rejected")
	}
	if !TagDirectLabVisitor("tok_guest_123456", "5.120.44.10", "Shiraz - MTN") {
		t.Fatalf("TagDirectLabVisitor failed")
	}

	// Verify live status reflects working hits and visitor label.
	live := GetDirectLabStatus()
	working := map[string]bool{}
	for _, c := range live.Configs {
		if c.Status == "working" {
			working[c.ID] = true
		}
	}
	if !working["c01-reality-tcp"] || !working["c06-direct-tls-ws"] || len(working) != 2 {
		t.Fatalf("expected exactly c01-reality-tcp and c06-direct-tls-ws working, got %+v", working)
	}
	if len(live.Visitors) != 1 || live.Visitors[0].Label != "Shiraz - MTN" || live.Visitors[0].SubFetches != 1 {
		t.Fatalf("unexpected visitors: %+v", live.Visitors)
	}

	// Verify Decoy Website + Guest Page via guestHandler.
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
	if recGuest.Code != http.StatusOK || !strings.Contains(recGuest.Body.String(), "Direct Network Compatibility Test") {
		t.Fatalf("guest page failed: %d", recGuest.Code)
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
