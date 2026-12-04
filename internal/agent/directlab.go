package agent

// Ephemeral Direct Config Lab runtime on a target server.
//
// Lets an administrator test ~15–20 real-world Xray configurations (VLESS
// Reality, Direct Real TLS behind a live decoy website, Cloudflare CDN, Plain
// HTTP-header / WebSocket, and Shadowsocks-2022) against a client's real ISP
// without modifying 3X-UI or leaving behind any temporary SSL certificates,
// processes, or firewall rules when the session expires or is stopped.

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nima786/portbridge/internal/engine"
	"github.com/Nima786/portbridge/internal/proxyproto"
)

// Cloudflare-supported HTTPS and HTTP ports (tried in priority order).
var (
	labCFHTTPSPorts = []int{443, 8443, 2053, 2083, 2087, 2096}
	labCFHTTPPorts  = []int{80, 8080, 8880, 2052, 2082, 2086, 2095}
)

var defaultLabRealitySNIs = []string{
	"www.samsung.com",
	"www.apple.com",
	"www.microsoft.com",
}

// DirectLabProbeInfo reports whether this server can host an isolated Direct
// Config Lab right now (Xray availability, version, and free ports).
type DirectLabProbeInfo struct {
	OK             bool   `json:"ok"`
	XrayFound      bool   `json:"xray_found"`
	XrayPath       string `json:"xray_path,omitempty"`
	XrayVersion    string `json:"xray_version,omitempty"`
	SingBoxFound   bool   `json:"singbox_found"`
	SingBoxPath    string `json:"singbox_path,omitempty"`
	SingBoxVersion string `json:"singbox_version,omitempty"`
	Port443Free    bool   `json:"port_443_free"`
	Port443Owner   string `json:"port_443_owner,omitempty"`
	Port80Free     bool   `json:"port_80_free"`
	FreeCFHTTPS    []int  `json:"free_cf_https,omitempty"`
	FreeCFHTTP     []int  `json:"free_cf_http,omitempty"`
	ActiveSession  string `json:"active_session,omitempty"`
}

// DirectLabStartRequest configures a new isolated Direct Config Lab session.
type DirectLabStartRequest struct {
	SessionID       string   `json:"session_id"`
	GuestToken      string   `json:"guest_token"`
	ServerAddr      string   `json:"server_addr"`
	DirectDomain    string   `json:"direct_domain,omitempty"`
	CDNDomain       string   `json:"cdn_domain,omitempty"`
	CleanCFIP       string   `json:"clean_cf_ip,omitempty"`
	CertPEM         string   `json:"cert_pem,omitempty"`
	KeyPEM          string   `json:"key_pem,omitempty"`
	CertSource      string   `json:"cert_source,omitempty"`
	TTLSeconds      int      `json:"ttl_seconds"`
	IncludeReality  bool     `json:"include_reality"`
	IncludeDirect   bool     `json:"include_direct"`
	IncludeCDN      bool     `json:"include_cdn"`
	IncludePlain    bool     `json:"include_plain"`
	IncludeUDP      bool     `json:"include_udp"`
	IncludeFragment bool     `json:"include_fragment"`
	IncludeNextGen  bool     `json:"include_nextgen"`
	RealitySNIs     []string `json:"reality_snis,omitempty"`
}

// DirectLabConfigItem describes one generated test config and its live hits.
type DirectLabConfigItem struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    string   `json:"category"`
	Protocol    string   `json:"protocol"`
	Transport   string   `json:"transport"`
	Security    string   `json:"security"`
	Port        int      `json:"port"`
	SNI         string   `json:"sni,omitempty"`
	Path        string   `json:"path,omitempty"`
	Recipe      string   `json:"recipe"`
	URI         string   `json:"uri"`
	Handshakes  int64    `json:"handshakes"`
	TrafficHits int64    `json:"traffic_hits"`
	UniqueIPs   []string `json:"unique_ips,omitempty"`
	LastHit     string   `json:"last_hit,omitempty"`
	Status      string   `json:"status"`
}

// DirectLabVisitor records a tester who opened the Guest Test Page or fetched
// the subscription URL.
type DirectLabVisitor struct {
	IP         string `json:"ip"`
	Label      string `json:"label,omitempty"`
	FirstAt    string `json:"first_at"`
	LastAt     string `json:"last_at"`
	SubFetches int    `json:"sub_fetches"`
}

// DirectLabStatus is the live snapshot returned by GET /api/directlab/status.
type DirectLabStatus struct {
	Active         bool                  `json:"active"`
	SessionID      string                `json:"session_id,omitempty"`
	GuestToken     string                `json:"guest_token,omitempty"`
	StartedAt      string                `json:"started_at,omitempty"`
	ExpiresAt      string                `json:"expires_at,omitempty"`
	RemainingSec   int                   `json:"remaining_sec,omitempty"`
	XrayPath       string                `json:"xray_path,omitempty"`
	XrayVersion    string                `json:"xray_version,omitempty"`
	SingBoxVersion string                `json:"singbox_version,omitempty"`
	HTTPSPort      int                   `json:"https_port,omitempty"`
	HTTPPort       int                   `json:"http_port,omitempty"`
	OpenPorts      []int                 `json:"open_ports,omitempty"`
	OpenUDPPorts   []int                 `json:"open_udp_ports,omitempty"`
	PortHopRange   string                `json:"port_hop_range,omitempty"`
	DirectDomain   string                `json:"direct_domain,omitempty"`
	CDNDomain      string                `json:"cdn_domain,omitempty"`
	CleanCFIP      string                `json:"clean_cf_ip,omitempty"`
	CertSource     string                `json:"cert_source,omitempty"`
	GuestURL       string                `json:"guest_url,omitempty"`
	SubURL         string                `json:"sub_url,omitempty"`
	FragSubURL     string                `json:"frag_sub_url,omitempty"`
	Notes          []string              `json:"notes,omitempty"`
	Configs        []DirectLabConfigItem `json:"configs,omitempty"`
	Visitors       []DirectLabVisitor    `json:"visitors,omitempty"`
	Error          string                `json:"error,omitempty"`
}

type labLogStat struct {
	hits    int64
	ips     []string
	lastHit string
}

type labConfigRuntime struct {
	item       DirectLabConfigItem
	handshakes atomic.Int64
}

type labSNITarget struct {
	addr       string
	proxyProto bool
	hits       []*labConfigRuntime
}

type directLabInstance struct {
	mu             sync.Mutex
	confDir        string
	sessionID      string
	guestToken     string
	workDir        string
	accessLog      string
	singboxLog     string
	startedAt      time.Time
	expiresAt      time.Time
	xrayPath       string
	xrayVersion    string
	singboxVersion string
	httpsPort      int
	httpPort       int
	openPorts      []int
	openUDPPorts   []int
	portHopRange   string
	directDomain   string
	cdnDomain      string
	cleanCFIP      string
	certSource     string
	guestURL       string
	subURL         string
	fragSubURL     string
	notes          []string
	configs        []*labConfigRuntime
	byID           map[string]*labConfigRuntime
	routeGroups    [][]*labConfigRuntime
	subText        string // base64-encoded main subscription payload (ALL configs in 1 link)
	fragSubJSON    string // optional JSON-array fallback of client-side TLS Fragment profiles
	rawURIs        []string
	visitors       map[string]*DirectLabVisitor

	peerMu          sync.Mutex
	peerByLocalPort map[int]string

	cancel     context.CancelFunc
	timer      *time.Timer
	listeners  []net.Listener
	guestSrv   *http.Server
	xrayCmd    *exec.Cmd
	singboxCmd *exec.Cmd
	stopped    bool
}

const (
	xrayCachedPath      = "/var/lib/portbridge/bin/xray"
	xrayFallbackVersion = "26.11.9"
)

var (
	directLabMu   sync.Mutex
	activeLab     *directLabInstance
	labXrayStart  = defaultLabXrayStart
	labXrayEnsure = defaultEnsureXrayBinary
	labXrayMocked bool
)

// SetLabXrayStartForTest swaps the isolated xray launcher during tests and
// returns a restore function.
func SetLabXrayStartForTest(fn func(ctx context.Context, xrayBin, cfgPath string) (*exec.Cmd, error)) func() {
	directLabMu.Lock()
	prev := labXrayStart
	prevEnsure := labXrayEnsure
	prevMock := labXrayMocked
	if fn != nil {
		labXrayStart = fn
		labXrayEnsure = func(_ context.Context, _ string) (string, string, error) {
			return "xray", "25.1.1", nil
		}
		labXrayMocked = true
	} else {
		labXrayStart = defaultLabXrayStart
		labXrayEnsure = defaultEnsureXrayBinary
		labXrayMocked = false
	}
	directLabMu.Unlock()
	return func() {
		directLabMu.Lock()
		labXrayStart = prev
		labXrayEnsure = prevEnsure
		labXrayMocked = prevMock
		directLabMu.Unlock()
	}
}

func defaultLabXrayStart(ctx context.Context, xrayBin, cfgPath string) (*exec.Cmd, error) {
	// Dry-run validate the generated JSON first so invalid configs fail cleanly.
	tctx, tcancel := context.WithTimeout(ctx, 10*time.Second)
	defer tcancel()
	if out, err := exec.CommandContext(tctx, xrayBin, "run", "-test", "-config", cfgPath).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("xray config check failed: %s", strings.TrimSpace(string(out)))
	}
	cmd := exec.CommandContext(ctx, xrayBin, "run", "-config", cfgPath)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting isolated xray: %w", err)
	}
	// Give xray a brief moment to bind its local ports and verify it didn't exit immediately.
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" && err != nil {
			msg = err.Error()
		}
		return nil, fmt.Errorf("isolated xray exited immediately: %s", msg)
	case <-time.After(450 * time.Millisecond):
		return cmd, nil
	}
}

// FindXrayBinary locates an installed xray-core binary (3X-UI, Marzban, system,
// or PortBridge's own cached binary at /var/lib/portbridge/bin/xray).
func FindXrayBinary() (string, string) {
	candidates := []string{
		"/usr/local/x-ui/bin/xray-linux-" + runtime.GOARCH,
		"/usr/local/x-ui/bin/xray-linux-amd64",
		"/usr/local/x-ui/bin/xray-linux-arm64",
		"/usr/local/bin/xray",
		"/usr/bin/xray",
		"/var/lib/marzban/xray-core/xray",
		xrayCachedPath,
	}
	if matches, err := filepath.Glob("/usr/local/x-ui/bin/xray*"); err == nil {
		candidates = append(candidates, matches...)
	}
	if p, err := exec.LookPath("xray"); err == nil && p != "" {
		candidates = append(candidates, p)
	}
	seen := map[string]bool{}
	for _, c := range candidates {
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		fi, err := os.Stat(c)
		if err != nil || fi.IsDir() {
			continue
		}
		if ver := readXrayVersion(c); ver != "" {
			return c, ver
		}
	}
	return "", ""
}

// defaultEnsureXrayBinary returns an existing xray-core binary or automatically
// downloads the official XTLS/Xray-core Linux amd64/arm64 release into
// /var/lib/portbridge/bin/xray (pure Go zip extraction, zero external packages).
func defaultEnsureXrayBinary(ctx context.Context, confDir string) (string, string, error) {
	if bin, ver := FindXrayBinary(); bin != "" {
		return bin, ver, nil
	}
	if _, isReal := hostFor(confDir).(systemHost); !isReal || runtime.GOOS != "linux" {
		return "", "", errors.New("xray-core binary not found")
	}
	var assetArch string
	switch runtime.GOARCH {
	case "amd64":
		assetArch = "64"
	case "arm64":
		assetArch = "arm64-v8a"
	default:
		return "", "", fmt.Errorf("automatic xray-core download is only supported on linux amd64/arm64 (got %s)", runtime.GOARCH)
	}

	ver := latestXrayVersion(ctx)
	if ver == "" {
		ver = xrayFallbackVersion
	}
	dlURL := fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/download/v%s/Xray-linux-%s.zip", ver, assetArch)

	dctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(dctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "portbridge-directlab")
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return "", "", fmt.Errorf("downloading xray-core v%s: %w", ver, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("downloading xray-core v%s returned HTTP %d", ver, resp.StatusCode)
	}

	if err := os.MkdirAll(filepath.Dir(xrayCachedPath), 0o755); err != nil {
		return "", "", err
	}
	tmpZip := xrayCachedPath + ".zip." + labRandHex(4)
	defer os.Remove(tmpZip)
	zf, err := os.OpenFile(tmpZip, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", "", err
	}
	_, copyErr := io.Copy(zf, io.LimitReader(resp.Body, 80<<20))
	closeErr := zf.Close()
	if copyErr != nil {
		return "", "", fmt.Errorf("saving xray-core archive: %w", copyErr)
	}
	if closeErr != nil {
		return "", "", closeErr
	}

	tmpBin := xrayCachedPath + ".tmp." + labRandHex(4)
	defer os.Remove(tmpBin)
	if err := extractXrayFromZip(tmpZip, tmpBin); err != nil {
		return "", "", fmt.Errorf("extracting xray-core archive: %w", err)
	}
	if err := os.Chmod(tmpBin, 0o755); err != nil {
		return "", "", err
	}
	if err := os.Rename(tmpBin, xrayCachedPath); err != nil {
		return "", "", err
	}
	gotVer := readXrayVersion(xrayCachedPath)
	if gotVer == "" {
		_ = os.Remove(xrayCachedPath)
		return "", "", errors.New("downloaded xray-core binary failed version check")
	}
	return xrayCachedPath, gotVer, nil
}

func latestXrayVersion(ctx context.Context) string {
	qctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, "https://api.github.com/repos/XTLS/Xray-core/releases/latest", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "portbridge-directlab")
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var payload struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&payload); err != nil {
		return ""
	}
	v := strings.TrimPrefix(strings.TrimSpace(payload.TagName), "v")
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(v) {
		return ""
	}
	return v
}

func extractXrayFromZip(zipPath, destPath string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if filepath.Base(f.Name) != "xray" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, cerr := io.Copy(out, io.LimitReader(rc, 120<<20))
		_ = rc.Close()
		serr := out.Close()
		if cerr != nil {
			return cerr
		}
		return serr
	}
	return errors.New("xray binary not found inside zip archive")
}

var xrayVerRe = regexp.MustCompile(`Xray\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)

func readXrayVersion(bin string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	if m := xrayVerRe.FindStringSubmatch(string(out)); len(m) == 2 {
		return m[1]
	}
	first := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	if len(first) > 48 {
		first = first[:48]
	}
	return first
}

// xrayXHTTPNetwork returns the XHTTP transport name supported by the detected
// xray-core version ("xhttp" on 24.11+, "splithttp" on 1.8.23–24.10, "" if older).
func xrayXHTTPNetwork(ver string) string {
	if ver == "" {
		return "xhttp"
	}
	parts := strings.Split(strings.TrimPrefix(ver, "v"), ".")
	if len(parts) < 2 {
		return "xhttp"
	}
	maj, _ := strconv.Atoi(parts[0])
	min, _ := strconv.Atoi(parts[1])
	switch {
	case maj >= 25 || (maj == 24 && min >= 11):
		return "xhttp"
	case maj == 24 || (maj == 1 && min >= 8):
		return "splithttp"
	default:
		return ""
	}
}

// xraySupportsHTTPUpgradeProxyProto reports whether the detected xray-core
// version supports httpupgradeSettings.acceptProxyProtocol (added in v1.8.9).
func xraySupportsHTTPUpgradeProxyProto(ver string) bool {
	if ver == "" {
		return true
	}
	parts := strings.Split(strings.TrimPrefix(ver, "v"), ".")
	if len(parts) < 2 {
		return true
	}
	maj, _ := strconv.Atoi(parts[0])
	min, _ := strconv.Atoi(parts[1])
	patch := 0
	if len(parts) >= 3 {
		patch, _ = strconv.Atoi(parts[2])
	}
	return maj >= 24 || (maj == 1 && (min > 8 || (min == 8 && patch >= 9)))
}

// xrayUsesMKCPLegacyFinalMask reports whether the detected xray-core version
// migrated mKCP header & seed from kcpSettings to streamSettings.finalmask.udp
// ("mkcp-legacy"), introduced in Xray-core v26.6.1.
func xrayUsesMKCPLegacyFinalMask(ver string) bool {
	if ver == "" {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(ver, "v"), ".")
	if len(parts) < 2 {
		return false
	}
	maj, _ := strconv.Atoi(parts[0])
	min, _ := strconv.Atoi(parts[1])
	patch := 0
	if len(parts) >= 3 {
		patch, _ = strconv.Atoi(parts[2])
	}
	return maj > 26 || (maj == 26 && (min > 6 || (min == 6 && patch >= 1)))
}

func probeDirectLab(confDir string) DirectLabProbeInfo {
	bin, ver := FindXrayBinary()
	sbBin, sbVer := FindSingBoxBinary()
	directLabMu.Lock()
	mocked := labXrayMocked
	sbMocked := labSingBoxMocked
	var actSess string
	if activeLab != nil && !activeLab.stopped {
		actSess = activeLab.sessionID
	}
	directLabMu.Unlock()
	if bin == "" && mocked {
		bin = "xray"
		ver = "25.1.1"
	}
	if sbBin == "" && sbMocked {
		sbBin = "sing-box"
		sbVer = singBoxFallbackVersion
	}
	info := DirectLabProbeInfo{
		OK:             true,
		XrayFound:      bin != "",
		XrayPath:       bin,
		XrayVersion:    ver,
		SingBoxFound:   sbBin != "",
		SingBoxPath:    sbBin,
		SingBoxVersion: sbVer,
		Port443Free:    portFreeTCP(443),
		Port80Free:     portFreeTCP(80),
		ActiveSession:  actSess,
	}
	if !info.Port443Free {
		info.Port443Owner = hostFor(confDir).ListenOwner(443)
	}
	for _, p := range labCFHTTPSPorts {
		if portFreeTCP(p) {
			info.FreeCFHTTPS = append(info.FreeCFHTTPS, p)
		}
	}
	for _, p := range labCFHTTPPorts {
		if portFreeTCP(p) {
			info.FreeCFHTTP = append(info.FreeCFHTTP, p)
		}
	}
	return info
}

func labWorkRoot(confDir string) string {
	if _, isReal := hostFor(confDir).(systemHost); isReal && runtime.GOOS == "linux" {
		return "/run/portbridge-lab"
	}
	return filepath.Join(os.TempDir(), "portbridge-lab")
}

// SweepStaleDirectLabs removes any leftover temporary lab directories and
// firewall tags from a previous crash or power loss.
func SweepStaleDirectLabs(confDir string) {
	if _, isReal := hostFor(confDir).(systemHost); !isReal {
		return
	}
	_ = os.RemoveAll("/run/portbridge-lab")
	labFirewallSweepAll(confDir)
}

func labFirewallOpen(confDir, sessionID string, tcpPorts, udpPorts []int) {
	if _, isReal := hostFor(confDir).(systemHost); !isReal || (len(tcpPorts) == 0 && len(udpPorts) == 0) {
		return
	}
	tag := "portbridge-lab:" + sessionID
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		for _, p := range tcpPorts {
			_, _ = hostRun(bin, "-w", "5", "-I", "INPUT", "1", "-p", "tcp", "--dport", strconv.Itoa(p),
				"-m", "comment", "--comment", tag, "-j", "ACCEPT")
		}
		for _, p := range udpPorts {
			_, _ = hostRun(bin, "-w", "5", "-I", "INPUT", "1", "-p", "udp", "--dport", strconv.Itoa(p),
				"-m", "comment", "--comment", tag, "-j", "ACCEPT")
		}
	}
}

func labFirewallClose(confDir, sessionID string) {
	if _, isReal := hostFor(confDir).(systemHost); !isReal || sessionID == "" {
		return
	}
	labFirewallDeleteMatching(confDir, "portbridge-lab:"+sessionID)
}

func labFirewallSweepAll(confDir string) {
	if _, isReal := hostFor(confDir).(systemHost); !isReal {
		return
	}
	labFirewallDeleteMatching(confDir, "portbridge-lab:")
}

func labFirewallDeleteMatching(confDir, substr string) {
	tables := []struct {
		table string
		chain string
	}{
		{table: "", chain: "INPUT"},
		{table: "nat", chain: "PREROUTING"},
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		for _, tc := range tables {
			listArgs := []string{"-w", "5"}
			if tc.table != "" {
				listArgs = append(listArgs, "-t", tc.table)
			}
			listArgs = append(listArgs, "-S", tc.chain)
			out, err := hostRun(bin, listArgs...)
			if err != nil {
				continue
			}
			prefix := "-A " + tc.chain + " "
			for _, line := range strings.Split(out, "\n") {
				if !strings.Contains(line, substr) || !strings.HasPrefix(line, prefix) {
					continue
				}
				fields := splitShellLike(strings.TrimPrefix(line, prefix))
				delArgs := []string{"-w", "5"}
				if tc.table != "" {
					delArgs = append(delArgs, "-t", tc.table)
				}
				delArgs = append(delArgs, "-D", tc.chain)
				delArgs = append(delArgs, fields...)
				_, _ = hostRun(bin, delArgs...)
			}
		}
	}
}

func splitShellLike(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case c == ' ' && !inQuote:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func labRandHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func labNewUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func labNewRealityKeyPair() (privB64, pubB64 string, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", "", err
	}
	// Apply RFC 7748 X25519 clamping so keys match `xray x25519` bit-for-bit.
	raw[0] &= 248
	raw[31] = (raw[31] & 127) | 64
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

func labNewSS2022Key() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return base64.StdEncoding.EncodeToString(raw)
}

func allocLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func allocPublicPort(preferred []int, used map[int]bool, fallbackStart int) (int, net.Listener, error) {
	directLabMu.Lock()
	mocked := labXrayMocked
	directLabMu.Unlock()
	if mocked {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, nil, err
		}
		p := ln.Addr().(*net.TCPAddr).Port
		used[p] = true
		return p, ln, nil
	}
	for _, p := range preferred {
		if used[p] {
			continue
		}
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(p))
		if err == nil {
			used[p] = true
			return p, ln, nil
		}
	}
	for p := fallbackStart; p < fallbackStart+100; p++ {
		if used[p] {
			continue
		}
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(p))
		if err == nil {
			used[p] = true
			return p, ln, nil
		}
	}
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		return 0, nil, err
	}
	p := ln.Addr().(*net.TCPAddr).Port
	used[p] = true
	return p, ln, nil
}

func allocPublicUDPPort(used map[int]bool, fallbackStart int) (int, error) {
	directLabMu.Lock()
	mocked := labXrayMocked
	directLabMu.Unlock()
	if mocked {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		p := pc.LocalAddr().(*net.UDPAddr).Port
		_ = pc.Close()
		used[p] = true
		return p, nil
	}
	for p := fallbackStart; p < fallbackStart+100; p++ {
		if used[p] {
			continue
		}
		pc, err := net.ListenPacket("udp", ":"+strconv.Itoa(p))
		if err == nil {
			_ = pc.Close()
			used[p] = true
			return p, nil
		}
	}
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return 0, err
	}
	p := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	used[p] = true
	return p, nil
}

// findExistingDomainCert checks standard certificate locations on a Linux
// server (Let's Encrypt, 3X-UI, acme.sh) so manual subdomains can reuse an
// existing valid certificate without generating a new one.
func findExistingDomainCert(domain string) (certPath, keyPath string) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	if domain == "" || strings.ContainsAny(domain, `/\.. `) && strings.Contains(domain, "..") {
		return "", ""
	}
	pairs := [][2]string{
		{"/etc/letsencrypt/live/" + domain + "/fullchain.pem", "/etc/letsencrypt/live/" + domain + "/privkey.pem"},
		{"/root/cert/" + domain + "/fullchain.pem", "/root/cert/" + domain + "/privkey.pem"},
		{"/root/cert/" + domain + ".crt", "/root/cert/" + domain + ".key"},
		{"/etc/x-ui/cert/" + domain + "/fullchain.pem", "/etc/x-ui/cert/" + domain + "/privkey.pem"},
		{"/root/.acme.sh/" + domain + "_ecc/fullchain.cer", "/root/.acme.sh/" + domain + "_ecc/" + domain + ".key"},
		{"/root/.acme.sh/" + domain + "/fullchain.cer", "/root/.acme.sh/" + domain + "/" + domain + ".key"},
	}
	for _, pair := range pairs {
		if _, err1 := os.Stat(pair[0]); err1 == nil {
			if _, err2 := os.Stat(pair[1]); err2 == nil {
				return pair[0], pair[1]
			}
		}
	}
	return "", ""
}

// StartDirectLab stops any previous lab session, writes an isolated temporary
// xray config + ephemeral certificate, launches the SNI router + decoy/guest
// portal + isolated xray process, and schedules guaranteed auto-wipe on TTL.
func StartDirectLab(req DirectLabStartRequest, confDir string) (DirectLabStatus, error) {
	var empty DirectLabStatus

	req.SessionID = strings.TrimSpace(req.SessionID)
	req.GuestToken = strings.TrimSpace(req.GuestToken)
	req.ServerAddr = strings.TrimSpace(req.ServerAddr)
	req.DirectDomain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(req.DirectDomain)), ".")
	req.CDNDomain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(req.CDNDomain)), ".")
	req.CleanCFIP = strings.TrimSpace(req.CleanCFIP)

	if req.SessionID == "" {
		req.SessionID = "lab_" + labRandHex(6)
	}
	if !tunnelNameRe.MatchString(req.SessionID) {
		return empty, errors.New("invalid lab session_id")
	}
	if req.GuestToken == "" {
		req.GuestToken = labRandHex(12)
	}
	if req.TTLSeconds < 300 {
		req.TTLSeconds = 300
	}
	if req.TTLSeconds > 86400 {
		req.TTLSeconds = 86400
	}
	if !req.IncludeReality && !req.IncludeDirect && !req.IncludeCDN && !req.IncludePlain && !req.IncludeUDP && !req.IncludeFragment && !req.IncludeNextGen {
		req.IncludeReality = true
		req.IncludePlain = true
		req.IncludeUDP = true
		if req.DirectDomain != "" {
			req.IncludeDirect = true
			req.IncludeFragment = true
		}
		if req.CDNDomain != "" {
			req.IncludeCDN = true
			req.IncludeFragment = true
		}
	}
	if req.IncludeDirect && req.DirectDomain == "" {
		req.IncludeDirect = false
	}
	if req.IncludeCDN && req.CDNDomain == "" {
		req.IncludeCDN = false
	}
	if req.IncludeFragment && !req.IncludeDirect && !req.IncludeCDN {
		req.IncludeFragment = false
	}
	if !req.IncludeReality && !req.IncludeDirect && !req.IncludeCDN && !req.IncludePlain && !req.IncludeUDP && !req.IncludeNextGen {
		return empty, errors.New("select at least one test group to run")
	}

	if req.ServerAddr == "" {
		v4, v6 := PublicAddresses()
		if len(v4) > 0 {
			req.ServerAddr = v4[0]
		} else if len(v6) > 0 {
			req.ServerAddr = v6[0]
		} else {
			req.ServerAddr = "127.0.0.1"
		}
	}

	needXray := req.IncludeReality || req.IncludeDirect || req.IncludeCDN || req.IncludePlain || req.IncludeUDP || req.IncludeFragment
	var xrayBin, xrayVer string
	if needXray {
		ectx, ecancel := context.WithTimeout(context.Background(), 70*time.Second)
		bin, ver, xerr := labXrayEnsure(ectx, confDir)
		ecancel()
		if xerr != nil {
			return empty, fmt.Errorf("preparing xray-core on this server: %w", xerr)
		}
		xrayBin, xrayVer = bin, ver
	}

	// Stop any existing session cleanly before starting a new one.
	StopDirectLab()

	workDir := filepath.Join(labWorkRoot(confDir), req.SessionID)
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return empty, fmt.Errorf("creating isolated lab directory: %w", err)
	}
	cleanupOnErr := true
	var listeners []net.Listener
	var openedPorts []int
	var openedUDPPorts []int
	var guestSrv *http.Server
	defer func() {
		if cleanupOnErr {
			if guestSrv != nil {
				_ = guestSrv.Close()
			}
			for _, ln := range listeners {
				_ = ln.Close()
			}
			labFirewallClose(confDir, req.SessionID)
			_ = os.RemoveAll(workDir)
		}
	}()

	// Prepare SSL cert inside isolated workDir (wiped completely on stop/expiry).
	var notes []string
	needTLS := req.IncludeDirect || req.IncludeCDN
	certFile := filepath.Join(workDir, "cert.pem")
	keyFile := filepath.Join(workDir, "key.pem")
	certSource := req.CertSource
	if needTLS {
		switch {
		case strings.TrimSpace(req.CertPEM) != "" && strings.TrimSpace(req.KeyPEM) != "":
			if err := os.WriteFile(certFile, []byte(req.CertPEM), 0o600); err != nil {
				return empty, fmt.Errorf("writing ephemeral cert: %w", err)
			}
			if err := os.WriteFile(keyFile, []byte(req.KeyPEM), 0o600); err != nil {
				return empty, fmt.Errorf("writing ephemeral key: %w", err)
			}
			if certSource == "" {
				certSource = "letsencrypt-dns01"
			}
		default:
			// Check for an existing cert on the target server (copying into workDir so we never modify original).
			foundC, foundK := "", ""
			if req.DirectDomain != "" {
				foundC, foundK = findExistingDomainCert(req.DirectDomain)
			}
			if foundC == "" && req.CDNDomain != "" {
				foundC, foundK = findExistingDomainCert(req.CDNDomain)
			}
			if foundC != "" {
				cb, err1 := os.ReadFile(foundC)
				kb, err2 := os.ReadFile(foundK)
				if err1 == nil && err2 == nil {
					_ = os.WriteFile(certFile, cb, 0o600)
					_ = os.WriteFile(keyFile, kb, 0o600)
					certSource = "existing-server-cert"
					notes = append(notes, "Reused existing server SSL certificate into isolated temporary lab.")
				}
			}
			if certSource == "" {
				cn := req.DirectDomain
				if cn == "" {
					cn = req.CDNDomain
				}
				if _, err := engine.EnsureCert(certFile, keyFile, cn); err != nil {
					return empty, fmt.Errorf("creating fallback self-signed cert: %w", err)
				}
				certSource = "self-signed"
				if req.IncludeDirect {
					notes = append(notes, "No trusted SSL certificate was provided for Direct TLS; using temporary self-signed cert (connect a Cloudflare account to auto-issue Let's Encrypt SSL).")
				} else {
					notes = append(notes, "Using temporary origin SSL cert for Cloudflare CDN (works on Cloudflare Full SSL mode).")
				}
			}
		}
	}

	// Choose Reality SNIs (3 distinct well-known TLS 1.3 destinations).
	snis := make([]string, 0, 3)
	for _, s := range req.RealitySNIs {
		s = strings.TrimSpace(strings.ToLower(s))
		if s != "" && engine.HostnameRe.MatchString(s) && !slices.Contains(snis, s) {
			snis = append(snis, s)
		}
	}
	for _, def := range defaultLabRealitySNIs {
		if len(snis) >= 3 {
			break
		}
		if !slices.Contains(snis, def) {
			snis = append(snis, def)
		}
	}

	// Allocate public ports (preferring 443 + CF-compatible HTTPS ports + 80/CF HTTP ports).
	usedPorts := map[int]bool{}
	httpsPort, httpsLn, err := allocPublicPort(labCFHTTPSPorts, usedPorts, 24443)
	if err != nil {
		return empty, fmt.Errorf("allocating primary HTTPS lab port: %w", err)
	}
	listeners = append(listeners, httpsLn)
	openedPorts = append(openedPorts, httpsPort)
	if httpsPort != 443 {
		notes = append(notes, fmt.Sprintf("Port 443 was busy on this server; primary HTTPS lab bound to Cloudflare-compatible port %d instead.", httpsPort))
	}

	var xhttpPort, grpcPort, altTLSPort int
	var xhttpLn, grpcLn, altTLSLn net.Listener
	xhttpNet := xrayXHTTPNetwork(xrayVer)

	if needTLS && xhttpNet != "" {
		xhttpPort, xhttpLn, err = allocPublicPort(labCFHTTPSPorts, usedPorts, 24450)
		if err != nil {
			return empty, fmt.Errorf("allocating XHTTP TLS port: %w", err)
		}
		listeners = append(listeners, xhttpLn)
		openedPorts = append(openedPorts, xhttpPort)
	}
	if needTLS {
		grpcPort, grpcLn, err = allocPublicPort(labCFHTTPSPorts, usedPorts, 24460)
		if err != nil {
			return empty, fmt.Errorf("allocating gRPC TLS port: %w", err)
		}
		listeners = append(listeners, grpcLn)
		openedPorts = append(openedPorts, grpcPort)
	}
	if req.IncludeReality || req.IncludeDirect {
		altTLSPort, altTLSLn, err = allocPublicPort(labCFHTTPSPorts, usedPorts, 24470)
		if err != nil {
			return empty, fmt.Errorf("allocating alt TLS/Reality port: %w", err)
		}
		listeners = append(listeners, altTLSLn)
		openedPorts = append(openedPorts, altTLSPort)
	}

	var plainHTTPPort, plainWSPort, ssPort int
	if req.IncludePlain {
		p1, ln1, err := allocPublicPort(labCFHTTPPorts, usedPorts, 24080)
		if err != nil {
			return empty, fmt.Errorf("allocating plain HTTP port: %w", err)
		}
		_ = ln1.Close() // Xray binds directly on this port.
		plainHTTPPort = p1
		openedPorts = append(openedPorts, plainHTTPPort)

		p2, ln2, err := allocPublicPort(labCFHTTPPorts, usedPorts, 24090)
		if err != nil {
			return empty, fmt.Errorf("allocating plain WS port: %w", err)
		}
		_ = ln2.Close()
		plainWSPort = p2
		openedPorts = append(openedPorts, plainWSPort)

		p3, ln3, err := allocPublicPort(nil, usedPorts, 24300)
		if err != nil {
			return empty, fmt.Errorf("allocating Shadowsocks port: %w", err)
		}
		_ = ln3.Close()
		ssPort = p3
		openedPorts = append(openedPorts, ssPort)
		openedUDPPorts = append(openedUDPPorts, ssPort)
	}

	var kcpPorts [4]int
	if req.IncludeUDP {
		for i := range kcpPorts {
			kp, err := allocPublicUDPPort(usedPorts, 24500+i*10)
			if err != nil {
				return empty, fmt.Errorf("allocating UDP mKCP port %d: %w", i+1, err)
			}
			kcpPorts[i] = kp
			openedUDPPorts = append(openedUDPPorts, kp)
		}
	}

	// Start local Go HTTP server for Decoy Website + Zero-Login Guest Test Portal,
	// wrapped in a PROXY protocol v1 listener so Direct TLS visits see real client IPs.
	rawGuestLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return empty, fmt.Errorf("starting local decoy/guest server: %w", err)
	}
	guestLn := newLabProxyProtoListener(rawGuestLn)
	listeners = append(listeners, guestLn)
	guestHTTPPort := rawGuestLn.Addr().(*net.TCPAddr).Port

	// Build isolated Xray JSON inbounds + test config list + SNI route maps.
	pathPrefix := "/pb" + labRandHex(4)
	wsPath := pathPrefix + "-ws"
	huPath := pathPrefix + "-hu"
	vmwsPath := pathPrefix + "-vm"
	xhttpPath := pathPrefix + "-xh"
	grpcSvc := "pb" + labRandHex(4) + "grpc"
	plainWSPath := pathPrefix + "-pws"

	accessLogPath := filepath.Join(workDir, "access.log")
	_ = os.WriteFile(accessLogPath, nil, 0o600)

	var inbounds []map[string]any
	var cfgs []*labConfigRuntime
	byID := map[string]*labConfigRuntime{}
	addCfg := func(it DirectLabConfigItem) *labConfigRuntime {
		it.Status = "untested"
		rt := &labConfigRuntime{item: it}
		cfgs = append(cfgs, rt)
		byID[it.ID] = rt
		return rt
	}

	primaryRoutes := map[string]*labSNITarget{}
	xhttpRoutes := map[string]*labSNITarget{}
	grpcRoutes := map[string]*labSNITarget{}
	altRoutes := map[string]*labSNITarget{}

	// References to shared Xray inbound settings maps so XHTTP Dual-Path and
	// Client-Side TLS Fragmentation can register dedicated UUIDs on existing
	// inbounds without opening any extra ports.
	var (
		realityPubKey       string
		realitySID          string
		realityXHSettings   map[string]any
		tlsXHTTPHubSettings map[string]any
		tlsXHTTPHubTarget   *labSNITarget
		directXHSettings    map[string]any
		cdnXHSettings       map[string]any
		directWSSettings    map[string]any
		cdnWSSettings       map[string]any
	)
	appendInboundClient := func(settings map[string]any, uuid, email string) {
		if settings == nil {
			return
		}
		if cur, ok := settings["clients"].([]map[string]any); ok {
			settings["clients"] = append(cur, map[string]any{"id": uuid, "email": email})
		}
	}

	addrHost := req.ServerAddr
	if ip := net.ParseIP(addrHost); ip != nil && ip.To4() == nil {
		addrHost = "[" + addrHost + "]"
	}
	portLabel := func(p int) string { return strconv.Itoa(p) }

	// ---- Group A: VLESS Reality ----
	if req.IncludeReality {
		privKey, pubKey, err := labNewRealityKeyPair()
		if err != nil {
			return empty, fmt.Errorf("generating Reality keypair: %w", err)
		}
		sid := labRandHex(4)
		realityPubKey = pubKey
		realitySID = sid

		// 1. Reality TCP Vision on primary HTTPS port
		pRTCP, err := allocLoopbackPort()
		if err != nil {
			return empty, err
		}
		uRTCP := labNewUUID()
		cRTCP := addCfg(DirectLabConfigItem{
			ID:        "c01-reality-tcp",
			Name:      fmt.Sprintf("01-Reality-TCP-Vision-%d", httpsPort),
			Category:  "reality",
			Protocol:  "vless",
			Transport: "tcp",
			Security:  "reality",
			Port:      httpsPort,
			SNI:       snis[0],
			Recipe:    fmt.Sprintf("3X-UI: VLESS · TCP · Reality · Flow xtls-rprx-vision · Port %d · Dest %s:443 · SNI %s", httpsPort, snis[0], snis[0]),
			URI: fmt.Sprintf("vless://%s@%s:%d?type=tcp&security=reality&pbk=%s&fp=chrome&sni=%s&sid=%s&spx=%%2F&flow=xtls-rprx-vision#%s",
				uRTCP, addrHost, httpsPort, pubKey, url.QueryEscape(snis[0]), sid, url.QueryEscape(fmt.Sprintf("01-Reality-TCP-Vision-%d", httpsPort))),
		})
		inbounds = append(inbounds, map[string]any{
			"tag":      cRTCP.item.ID,
			"listen":   "127.0.0.1",
			"port":     pRTCP,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []map[string]any{{"id": uRTCP, "flow": "xtls-rprx-vision", "email": cRTCP.item.ID}},
				"decryption": "none",
			},
			"streamSettings": map[string]any{
				"network":     "tcp",
				"security":    "reality",
				"tcpSettings": map[string]any{"acceptProxyProtocol": true},
				"realitySettings": map[string]any{
					"show":        false,
					"dest":        snis[0] + ":443",
					"xver":        0,
					"serverNames": []string{snis[0]},
					"privateKey":  privKey,
					"shortIds":    []string{sid},
				},
			},
		})
		primaryRoutes[snis[0]] = &labSNITarget{addr: "127.0.0.1:" + portLabel(pRTCP), proxyProto: true, hits: []*labConfigRuntime{cRTCP}}

		// 2. Reality XHTTP/SplitHTTP on primary HTTPS port (SNI #2) — auto + explicit packet-up
		if xhttpNet != "" {
			pRXH, err := allocLoopbackPort()
			if err != nil {
				return empty, err
			}
			uRXH := labNewUUID()
			cRXH := addCfg(DirectLabConfigItem{
				ID:        "c02-reality-xhttp",
				Name:      fmt.Sprintf("02-Reality-XHTTP-%d", httpsPort),
				Category:  "reality",
				Protocol:  "vless",
				Transport: xhttpNet,
				Security:  "reality",
				Port:      httpsPort,
				SNI:       snis[1],
				Path:      xhttpPath,
				Recipe:    fmt.Sprintf("3X-UI: VLESS · %s (mode: auto) · Reality · Port %d · Dest %s:443 · SNI %s · Path %s", strings.ToUpper(xhttpNet), httpsPort, snis[1], snis[1], xhttpPath),
				URI: fmt.Sprintf("vless://%s@%s:%d?type=%s&security=reality&pbk=%s&fp=chrome&sni=%s&sid=%s&path=%s&mode=auto#%s",
					uRXH, addrHost, httpsPort, xhttpNet, pubKey, url.QueryEscape(snis[1]), sid, url.QueryEscape(xhttpPath), url.QueryEscape(fmt.Sprintf("02-Reality-XHTTP-%d", httpsPort))),
			})
			rxhClients := []map[string]any{{"id": uRXH, "email": cRXH.item.ID}}
			rxhHits := []*labConfigRuntime{cRXH}
			if xhttpNet == "xhttp" {
				uRXHPkt := labNewUUID()
				pktName := fmt.Sprintf("02b-Reality-XHTTP-PacketUp-%d", httpsPort)
				cRXHPkt := addCfg(DirectLabConfigItem{
					ID:        "c02b-reality-xhttp-pktup",
					Name:      pktName,
					Category:  "reality",
					Protocol:  "vless",
					Transport: "xhttp",
					Security:  "reality",
					Port:      httpsPort,
					SNI:       snis[1],
					Path:      xhttpPath,
					Recipe:    fmt.Sprintf("3X-UI: VLESS · XHTTP (mode: packet-up) · Reality · Port %d · Dest %s:443 · SNI %s · Path %s", httpsPort, snis[1], snis[1], xhttpPath),
					URI: fmt.Sprintf("vless://%s@%s:%d?type=xhttp&security=reality&pbk=%s&fp=chrome&sni=%s&sid=%s&path=%s&mode=packet-up#%s",
						uRXHPkt, addrHost, httpsPort, pubKey, url.QueryEscape(snis[1]), sid, url.QueryEscape(xhttpPath), url.QueryEscape(pktName)),
				})
				rxhClients = append(rxhClients, map[string]any{"id": uRXHPkt, "email": cRXHPkt.item.ID})
				rxhHits = append(rxhHits, cRXHPkt)
			}
			ss := map[string]any{
				"network":  xhttpNet,
				"security": "reality",
				"realitySettings": map[string]any{
					"show":        false,
					"dest":        snis[1] + ":443",
					"xver":        0,
					"serverNames": []string{snis[1]},
					"privateKey":  privKey,
					"shortIds":    []string{sid},
				},
			}
			if xhttpNet == "xhttp" {
				ss["xhttpSettings"] = map[string]any{"path": xhttpPath, "mode": "auto"}
			} else {
				ss["splithttpSettings"] = map[string]any{"path": xhttpPath}
			}
			rxhSettings := map[string]any{"clients": rxhClients, "decryption": "none"}
			realityXHSettings = rxhSettings
			inbounds = append(inbounds, map[string]any{
				"tag":            cRXH.item.ID,
				"listen":         "127.0.0.1",
				"port":           pRXH,
				"protocol":       "vless",
				"settings":       rxhSettings,
				"streamSettings": ss,
			})
			primaryRoutes[snis[1]] = &labSNITarget{addr: "127.0.0.1:" + portLabel(pRXH), hits: rxhHits}
		}

		// 3. Reality gRPC on primary HTTPS port (SNI #3)
		pRGRPC, err := allocLoopbackPort()
		if err != nil {
			return empty, err
		}
		uRGRPC := labNewUUID()
		cRGRPC := addCfg(DirectLabConfigItem{
			ID:        "c03-reality-grpc",
			Name:      fmt.Sprintf("03-Reality-gRPC-%d", httpsPort),
			Category:  "reality",
			Protocol:  "vless",
			Transport: "grpc",
			Security:  "reality",
			Port:      httpsPort,
			SNI:       snis[2],
			Path:      grpcSvc,
			Recipe:    fmt.Sprintf("3X-UI: VLESS · gRPC · Reality · Port %d · Dest %s:443 · SNI %s · ServiceName %s", httpsPort, snis[2], snis[2], grpcSvc),
			URI: fmt.Sprintf("vless://%s@%s:%d?type=grpc&security=reality&pbk=%s&fp=chrome&sni=%s&sid=%s&serviceName=%s&mode=gun#%s",
				uRGRPC, addrHost, httpsPort, pubKey, url.QueryEscape(snis[2]), sid, url.QueryEscape(grpcSvc), url.QueryEscape(fmt.Sprintf("03-Reality-gRPC-%d", httpsPort))),
		})
		inbounds = append(inbounds, map[string]any{
			"tag":      cRGRPC.item.ID,
			"listen":   "127.0.0.1",
			"port":     pRGRPC,
			"protocol": "vless",
			"settings": map[string]any{"clients": []map[string]any{{"id": uRGRPC, "email": cRGRPC.item.ID}}, "decryption": "none"},
			"streamSettings": map[string]any{
				"network":      "grpc",
				"security":     "reality",
				"grpcSettings": map[string]any{"serviceName": grpcSvc},
				"realitySettings": map[string]any{
					"show":        false,
					"dest":        snis[2] + ":443",
					"xver":        0,
					"serverNames": []string{snis[2]},
					"privateKey":  privKey,
					"shortIds":    []string{sid},
				},
			},
		})
		primaryRoutes[snis[2]] = &labSNITarget{addr: "127.0.0.1:" + portLabel(pRGRPC), hits: []*labConfigRuntime{cRGRPC}}

		// 4. Reality TCP Vision on Alternate HTTPS port (tests port-443 vs alt-port blocking)
		if altTLSPort > 0 {
			pRAlt, err := allocLoopbackPort()
			if err != nil {
				return empty, err
			}
			uRAlt := labNewUUID()
			cRAlt := addCfg(DirectLabConfigItem{
				ID:        "c04-reality-altport",
				Name:      fmt.Sprintf("04-Reality-TCP-AltPort-%d", altTLSPort),
				Category:  "reality",
				Protocol:  "vless",
				Transport: "tcp",
				Security:  "reality",
				Port:      altTLSPort,
				SNI:       snis[0],
				Recipe:    fmt.Sprintf("3X-UI: VLESS · TCP · Reality · Flow xtls-rprx-vision · Port %d · Dest %s:443", altTLSPort, snis[0]),
				URI: fmt.Sprintf("vless://%s@%s:%d?type=tcp&security=reality&pbk=%s&fp=chrome&sni=%s&sid=%s&spx=%%2F&flow=xtls-rprx-vision#%s",
					uRAlt, addrHost, altTLSPort, pubKey, url.QueryEscape(snis[0]), sid, url.QueryEscape(fmt.Sprintf("04-Reality-TCP-AltPort-%d", altTLSPort))),
			})
			inbounds = append(inbounds, map[string]any{
				"tag":      cRAlt.item.ID,
				"listen":   "127.0.0.1",
				"port":     pRAlt,
				"protocol": "vless",
				"settings": map[string]any{"clients": []map[string]any{{"id": uRAlt, "flow": "xtls-rprx-vision", "email": cRAlt.item.ID}}, "decryption": "none"},
				"streamSettings": map[string]any{
					"network":     "tcp",
					"security":    "reality",
					"tcpSettings": map[string]any{"acceptProxyProtocol": true},
					"realitySettings": map[string]any{
						"show":        false,
						"dest":        snis[0] + ":443",
						"xver":        0,
						"serverNames": []string{snis[0]},
						"privateKey":  privKey,
						"shortIds":    []string{sid},
					},
				},
			})
			altRoutes[snis[0]] = &labSNITarget{addr: "127.0.0.1:" + portLabel(pRAlt), proxyProto: true, hits: []*labConfigRuntime{cRAlt}}
		}
	}

	allowInsecureParam := ""
	if certSource == "self-signed" {
		allowInsecureParam = "&allowInsecure=1"
	}

	// Helper to build a TLS Hub (Vision + WS + HTTPUpgrade + VMess-WS + Decoy/Guest fallback)
	// plus native XHTTP & gRPC inbounds for either Direct Real TLS or Cloudflare CDN.
	buildTLSSuite := func(isCDN bool, dom, connectHost string, numOffset int) error {
		cat := "direct-tls"
		labelPrefix := "Direct-TLS"
		if isCDN {
			cat = "cf-cdn"
			labelPrefix = "CF-CDN"
		}
		insecureQ := ""
		if !isCDN {
			insecureQ = allowInsecureParam
		}

		// Local fallback targets behind the TLS Hub
		pWS, err := allocLoopbackPort()
		if err != nil {
			return err
		}
		pHU, err := allocLoopbackPort()
		if err != nil {
			return err
		}
		pVMWS, err := allocLoopbackPort()
		if err != nil {
			return err
		}
		pHub, err := allocLoopbackPort()
		if err != nil {
			return err
		}

		var hubHits []*labConfigRuntime
		var hubClients []map[string]any

		// Direct TLS also supports VLESS TCP Vision directly on the TLS Hub (CF CDN only proxies HTTP/WS/XHTTP/gRPC).
		if !isCDN {
			uVis := labNewUUID()
			cVis := addCfg(DirectLabConfigItem{
				ID:        fmt.Sprintf("c%02d-direct-vision", numOffset),
				Name:      fmt.Sprintf("%02d-%s-Vision-%d", numOffset, labelPrefix, httpsPort),
				Category:  cat,
				Protocol:  "vless",
				Transport: "tcp",
				Security:  "tls",
				Port:      httpsPort,
				SNI:       dom,
				Recipe:    fmt.Sprintf("3X-UI: VLESS · TCP · Real TLS · Flow xtls-rprx-vision · Port %d · Domain/SNI %s (with Decoy Website fallback)", httpsPort, dom),
				URI: fmt.Sprintf("vless://%s@%s:%d?type=tcp&security=tls&sni=%s&fp=chrome&flow=xtls-rprx-vision%s#%s",
					uVis, connectHost, httpsPort, url.QueryEscape(dom), insecureQ, url.QueryEscape(fmt.Sprintf("%02d-%s-Vision-%d", numOffset, labelPrefix, httpsPort))),
			})
			hubClients = append(hubClients, map[string]any{"id": uVis, "flow": "xtls-rprx-vision", "email": cVis.item.ID})
			hubHits = append(hubHits, cVis)
			numOffset++
		} else {
			// Placeholder non-shared UUID so Xray accepts the VLESS fallback hub cleanly.
			hubClients = append(hubClients, map[string]any{"id": labNewUUID(), "email": "cdn-hub-fallback"})
		}

		// VLESS + Real TLS + WebSocket
		uWS := labNewUUID()
		cWS := addCfg(DirectLabConfigItem{
			ID:        fmt.Sprintf("c%02d-%s-ws", numOffset, cat),
			Name:      fmt.Sprintf("%02d-%s-WS-%d", numOffset, labelPrefix, httpsPort),
			Category:  cat,
			Protocol:  "vless",
			Transport: "ws",
			Security:  "tls",
			Port:      httpsPort,
			SNI:       dom,
			Path:      wsPath,
			Recipe:    fmt.Sprintf("3X-UI: VLESS · WebSocket · Real TLS · Port %d · SNI/Host %s · Path %s (behind Decoy Website)", httpsPort, dom, wsPath),
			URI: fmt.Sprintf("vless://%s@%s:%d?type=ws&security=tls&sni=%s&host=%s&path=%s&fp=chrome%s#%s",
				uWS, connectHost, httpsPort, url.QueryEscape(dom), url.QueryEscape(dom), url.QueryEscape(wsPath), insecureQ,
				url.QueryEscape(fmt.Sprintf("%02d-%s-WS-%d", numOffset, labelPrefix, httpsPort))),
		})
		hubHits = append(hubHits, cWS)
		numOffset++

		// VLESS + Real TLS + HTTPUpgrade
		uHU := labNewUUID()
		cHU := addCfg(DirectLabConfigItem{
			ID:        fmt.Sprintf("c%02d-%s-hu", numOffset, cat),
			Name:      fmt.Sprintf("%02d-%s-HTTPUpgrade-%d", numOffset, labelPrefix, httpsPort),
			Category:  cat,
			Protocol:  "vless",
			Transport: "httpupgrade",
			Security:  "tls",
			Port:      httpsPort,
			SNI:       dom,
			Path:      huPath,
			Recipe:    fmt.Sprintf("3X-UI: VLESS · HTTPUpgrade · Real TLS · Port %d · SNI/Host %s · Path %s", httpsPort, dom, huPath),
			URI: fmt.Sprintf("vless://%s@%s:%d?type=httpupgrade&security=tls&sni=%s&host=%s&path=%s&fp=chrome%s#%s",
				uHU, connectHost, httpsPort, url.QueryEscape(dom), url.QueryEscape(dom), url.QueryEscape(huPath), insecureQ,
				url.QueryEscape(fmt.Sprintf("%02d-%s-HTTPUpgrade-%d", numOffset, labelPrefix, httpsPort))),
		})
		hubHits = append(hubHits, cHU)
		numOffset++

		// VMess + Real TLS + WebSocket
		uVM := labNewUUID()
		vmName := fmt.Sprintf("%02d-%s-VMess-WS-%d", numOffset, labelPrefix, httpsPort)
		vmPayload := map[string]any{
			"v": "2", "ps": vmName, "add": connectHost, "port": portLabel(httpsPort),
			"id": uVM, "aid": "0", "scy": "auto", "net": "ws", "type": "none",
			"host": dom, "path": vmwsPath, "tls": "tls", "sni": dom, "fp": "chrome",
		}
		if !isCDN && certSource == "self-signed" {
			vmPayload["allowInsecure"] = true
		}
		vmRaw, _ := json.Marshal(vmPayload)
		cVM := addCfg(DirectLabConfigItem{
			ID:        fmt.Sprintf("c%02d-%s-vmess-ws", numOffset, cat),
			Name:      vmName,
			Category:  cat,
			Protocol:  "vmess",
			Transport: "ws",
			Security:  "tls",
			Port:      httpsPort,
			SNI:       dom,
			Path:      vmwsPath,
			Recipe:    fmt.Sprintf("3X-UI: VMess · WebSocket · Real TLS · Port %d · SNI/Host %s · Path %s", httpsPort, dom, vmwsPath),
			URI:       "vmess://" + base64.StdEncoding.EncodeToString(vmRaw),
		})
		hubHits = append(hubHits, cVM)
		numOffset++

		// Add Hub + internal fallback inbounds to xray.json (with PROXY protocol v1 passthrough).
		huPP := xraySupportsHTTPUpgradeProxyProto(xrayVer)
		huFallback := map[string]any{"path": huPath, "dest": pHU}
		huSettings := map[string]any{"path": huPath}
		if huPP {
			huFallback["xver"] = 1
			huSettings["acceptProxyProtocol"] = true
		}
		wsSettingsMap := map[string]any{"clients": []map[string]any{{"id": uWS, "email": cWS.item.ID}}, "decryption": "none"}
		if isCDN {
			cdnWSSettings = wsSettingsMap
		} else {
			directWSSettings = wsSettingsMap
		}
		inbounds = append(inbounds,
			map[string]any{
				"tag":      cat + "-tls-hub",
				"listen":   "127.0.0.1",
				"port":     pHub,
				"protocol": "vless",
				"settings": map[string]any{
					"clients":    hubClients,
					"decryption": "none",
					"fallbacks": []map[string]any{
						{"path": wsPath, "dest": pWS, "xver": 1},
						huFallback,
						{"path": vmwsPath, "dest": pVMWS, "xver": 1},
						{"dest": guestHTTPPort, "xver": 1},
					},
				},
				"streamSettings": map[string]any{
					"network":     "tcp",
					"security":    "tls",
					"tcpSettings": map[string]any{"acceptProxyProtocol": true},
					"tlsSettings": map[string]any{
						"serverName":   dom,
						"alpn":         []string{"http/1.1"},
						"certificates": []map[string]any{{"certificateFile": certFile, "keyFile": keyFile}},
					},
				},
			},
			map[string]any{
				"tag":            cWS.item.ID,
				"listen":         "127.0.0.1",
				"port":           pWS,
				"protocol":       "vless",
				"settings":       wsSettingsMap,
				"streamSettings": map[string]any{"network": "ws", "security": "none", "wsSettings": map[string]any{"path": wsPath, "acceptProxyProtocol": true}},
			},
			map[string]any{
				"tag":            cHU.item.ID,
				"listen":         "127.0.0.1",
				"port":           pHU,
				"protocol":       "vless",
				"settings":       map[string]any{"clients": []map[string]any{{"id": uHU, "email": cHU.item.ID}}, "decryption": "none"},
				"streamSettings": map[string]any{"network": "httpupgrade", "security": "none", "httpupgradeSettings": huSettings},
			},
			map[string]any{
				"tag":            cVM.item.ID,
				"listen":         "127.0.0.1",
				"port":           pVMWS,
				"protocol":       "vmess",
				"settings":       map[string]any{"clients": []map[string]any{{"id": uVM, "email": cVM.item.ID}}},
				"streamSettings": map[string]any{"network": "ws", "security": "none", "wsSettings": map[string]any{"path": vmwsPath, "acceptProxyProtocol": true}},
			},
		)
		primaryRoutes[dom] = &labSNITarget{addr: "127.0.0.1:" + portLabel(pHub), proxyProto: true, hits: hubHits}

		// Native Real-TLS XHTTP/SplitHTTP on xhttpPort (auto + explicit packet-up).
		// Direct TLS and CF CDN share ONE xhttp-tls-hub inbound (backed by our SAN
		// cert covering both domains) so XHTTP Asymmetric Dual-Path (CF upload <->
		// Direct download) shares a single Xray XHTTP session table!
		if xhttpPort > 0 && xhttpNet != "" {
			uXH := labNewUUID()
			xhName := fmt.Sprintf("%02d-%s-XHTTP-%d", numOffset, labelPrefix, xhttpPort)
			cXH := addCfg(DirectLabConfigItem{
				ID:        fmt.Sprintf("c%02d-%s-xhttp", numOffset, cat),
				Name:      xhName,
				Category:  cat,
				Protocol:  "vless",
				Transport: xhttpNet,
				Security:  "tls",
				Port:      xhttpPort,
				SNI:       dom,
				Path:      xhttpPath,
				Recipe:    fmt.Sprintf("3X-UI: VLESS · %s (mode: auto) · Real TLS · Port %d · SNI/Host %s · Path %s", strings.ToUpper(xhttpNet), xhttpPort, dom, xhttpPath),
				URI: fmt.Sprintf("vless://%s@%s:%d?type=%s&security=tls&sni=%s&host=%s&path=%s&mode=auto&fp=chrome%s#%s",
					uXH, connectHost, xhttpPort, xhttpNet, url.QueryEscape(dom), url.QueryEscape(dom), url.QueryEscape(xhttpPath), insecureQ, url.QueryEscape(xhName)),
			})
			xhClients := []map[string]any{{"id": uXH, "email": cXH.item.ID}}
			xhHits := []*labConfigRuntime{cXH}
			if xhttpNet == "xhttp" {
				uXHPkt := labNewUUID()
				pktName := fmt.Sprintf("%02db-%s-XHTTP-PacketUp-%d", numOffset, labelPrefix, xhttpPort)
				cXHPkt := addCfg(DirectLabConfigItem{
					ID:        fmt.Sprintf("c%02db-%s-xhttp-pktup", numOffset, cat),
					Name:      pktName,
					Category:  cat,
					Protocol:  "vless",
					Transport: "xhttp",
					Security:  "tls",
					Port:      xhttpPort,
					SNI:       dom,
					Path:      xhttpPath,
					Recipe:    fmt.Sprintf("3X-UI: VLESS · XHTTP (mode: packet-up) · Real TLS · Port %d · SNI/Host %s · Path %s", xhttpPort, dom, xhttpPath),
					URI: fmt.Sprintf("vless://%s@%s:%d?type=xhttp&security=tls&sni=%s&host=%s&path=%s&mode=packet-up&fp=chrome%s#%s",
						uXHPkt, connectHost, xhttpPort, url.QueryEscape(dom), url.QueryEscape(dom), url.QueryEscape(xhttpPath), insecureQ, url.QueryEscape(pktName)),
				})
				xhClients = append(xhClients, map[string]any{"id": uXHPkt, "email": cXHPkt.item.ID})
				xhHits = append(xhHits, cXHPkt)
			}
			if tlsXHTTPHubSettings == nil {
				pXH, err := allocLoopbackPort()
				if err != nil {
					return err
				}
				ss := map[string]any{
					"network":  xhttpNet,
					"security": "tls",
					"tlsSettings": map[string]any{
						"alpn":         []string{"h2", "http/1.1"},
						"certificates": []map[string]any{{"certificateFile": certFile, "keyFile": keyFile}},
					},
				}
				if xhttpNet == "xhttp" {
					ss["xhttpSettings"] = map[string]any{"path": xhttpPath, "mode": "auto"}
				} else {
					ss["splithttpSettings"] = map[string]any{"path": xhttpPath}
				}
				tlsXHTTPHubSettings = map[string]any{"clients": xhClients, "decryption": "none"}
				inbounds = append(inbounds, map[string]any{
					"tag":            "xhttp-tls-hub",
					"listen":         "127.0.0.1",
					"port":           pXH,
					"protocol":       "vless",
					"settings":       tlsXHTTPHubSettings,
					"streamSettings": ss,
				})
				tlsXHTTPHubTarget = &labSNITarget{addr: "127.0.0.1:" + portLabel(pXH), hits: xhHits}
			} else {
				for _, cl := range xhClients {
					if id, _ := cl["id"].(string); id != "" {
						em, _ := cl["email"].(string)
						appendInboundClient(tlsXHTTPHubSettings, id, em)
					}
				}
				tlsXHTTPHubTarget.hits = append(tlsXHTTPHubTarget.hits, xhHits...)
			}
			if isCDN {
				cdnXHSettings = tlsXHTTPHubSettings
			} else {
				directXHSettings = tlsXHTTPHubSettings
			}
			xhttpRoutes[dom] = tlsXHTTPHubTarget
			numOffset++
		}

		// Native Real-TLS gRPC on grpcPort
		if grpcPort > 0 {
			pGR, err := allocLoopbackPort()
			if err != nil {
				return err
			}
			uGR := labNewUUID()
			grName := fmt.Sprintf("%02d-%s-gRPC-%d", numOffset, labelPrefix, grpcPort)
			cGR := addCfg(DirectLabConfigItem{
				ID:        fmt.Sprintf("c%02d-%s-grpc", numOffset, cat),
				Name:      grName,
				Category:  cat,
				Protocol:  "vless",
				Transport: "grpc",
				Security:  "tls",
				Port:      grpcPort,
				SNI:       dom,
				Path:      grpcSvc,
				Recipe:    fmt.Sprintf("3X-UI: VLESS · gRPC · Real TLS · Port %d · SNI %s · ServiceName %s", grpcPort, dom, grpcSvc),
				URI: fmt.Sprintf("vless://%s@%s:%d?type=grpc&security=tls&sni=%s&serviceName=%s&mode=gun&fp=chrome%s#%s",
					uGR, connectHost, grpcPort, url.QueryEscape(dom), url.QueryEscape(grpcSvc), insecureQ, url.QueryEscape(grName)),
			})
			inbounds = append(inbounds, map[string]any{
				"tag":      cGR.item.ID,
				"listen":   "127.0.0.1",
				"port":     pGR,
				"protocol": "vless",
				"settings": map[string]any{"clients": []map[string]any{{"id": uGR, "email": cGR.item.ID}}, "decryption": "none"},
				"streamSettings": map[string]any{
					"network":      "grpc",
					"security":     "tls",
					"grpcSettings": map[string]any{"serviceName": grpcSvc},
					"tlsSettings": map[string]any{
						"serverName":   dom,
						"alpn":         []string{"h2"},
						"certificates": []map[string]any{{"certificateFile": certFile, "keyFile": keyFile}},
					},
				},
			})
			grpcRoutes[dom] = &labSNITarget{addr: "127.0.0.1:" + portLabel(pGR), hits: []*labConfigRuntime{cGR}}
			numOffset++
		}

		// Native Trojan + Real TLS on altTLSPort (Direct TLS only)
		if !isCDN && altTLSPort > 0 {
			pTr, err := allocLoopbackPort()
			if err != nil {
				return err
			}
			trPass := "pbt_" + labRandHex(10)
			trName := fmt.Sprintf("%02d-%s-Trojan-%d", numOffset, labelPrefix, altTLSPort)
			cTr := addCfg(DirectLabConfigItem{
				ID:        fmt.Sprintf("c%02d-direct-trojan", numOffset),
				Name:      trName,
				Category:  cat,
				Protocol:  "trojan",
				Transport: "tcp",
				Security:  "tls",
				Port:      altTLSPort,
				SNI:       dom,
				Recipe:    fmt.Sprintf("3X-UI: Trojan · TCP · Real TLS · Port %d · SNI %s", altTLSPort, dom),
				URI: fmt.Sprintf("trojan://%s@%s:%d?type=tcp&security=tls&sni=%s&fp=chrome%s#%s",
					url.QueryEscape(trPass), connectHost, altTLSPort, url.QueryEscape(dom), insecureQ, url.QueryEscape(trName)),
			})
			inbounds = append(inbounds, map[string]any{
				"tag":      cTr.item.ID,
				"listen":   "127.0.0.1",
				"port":     pTr,
				"protocol": "trojan",
				"settings": map[string]any{
					"clients":   []map[string]any{{"password": trPass, "email": cTr.item.ID}},
					"fallbacks": []map[string]any{{"dest": guestHTTPPort, "xver": 1}},
				},
				"streamSettings": map[string]any{
					"network":     "tcp",
					"security":    "tls",
					"tcpSettings": map[string]any{"acceptProxyProtocol": true},
					"tlsSettings": map[string]any{
						"serverName":   dom,
						"alpn":         []string{"http/1.1"},
						"certificates": []map[string]any{{"certificateFile": certFile, "keyFile": keyFile}},
					},
				},
			})
			altRoutes[dom] = &labSNITarget{addr: "127.0.0.1:" + portLabel(pTr), proxyProto: true, hits: []*labConfigRuntime{cTr}}
		}
		return nil
	}

	if req.IncludeDirect {
		if err := buildTLSSuite(false, req.DirectDomain, req.DirectDomain, 5); err != nil {
			return empty, err
		}
	}
	if req.IncludeCDN {
		cfHost := req.CDNDomain
		if req.CleanCFIP != "" {
			cfHost = req.CleanCFIP
			if ip := net.ParseIP(cfHost); ip != nil && ip.To4() == nil {
				cfHost = "[" + cfHost + "]"
			}
		}
		if err := buildTLSSuite(true, req.CDNDomain, cfHost, 12); err != nil {
			return empty, err
		}
	}

	// ---- Group D: Plain / HTTP-Obfs & Baseline ----
	if req.IncludePlain {
		// 17. VMess + TCP + HTTP Header disguise
		uHTTP := labNewUUID()
		httpHost := "varzesh3.com"
		if req.DirectDomain != "" {
			httpHost = req.DirectDomain
		}
		vmHTTPName := fmt.Sprintf("17-Plain-VMess-TCP-HTTP-%d", plainHTTPPort)
		vmHTTPRaw, _ := json.Marshal(map[string]any{
			"v": "2", "ps": vmHTTPName, "add": addrHost, "port": portLabel(plainHTTPPort),
			"id": uHTTP, "aid": "0", "scy": "auto", "net": "tcp", "type": "http",
			"host": httpHost, "path": "/", "tls": "none",
		})
		cHTTP := addCfg(DirectLabConfigItem{
			ID:        "c17-plain-tcp-http",
			Name:      vmHTTPName,
			Category:  "plain",
			Protocol:  "vmess",
			Transport: "tcp-http",
			Security:  "none",
			Port:      plainHTTPPort,
			SNI:       httpHost,
			Path:      "/",
			Recipe:    fmt.Sprintf("3X-UI: VMess · TCP · HTTP Header Obfs · No TLS · Port %d · Host %s", plainHTTPPort, httpHost),
			URI:       "vmess://" + base64.StdEncoding.EncodeToString(vmHTTPRaw),
		})
		inbounds = append(inbounds, map[string]any{
			"tag":      cHTTP.item.ID,
			"listen":   "0.0.0.0",
			"port":     plainHTTPPort,
			"protocol": "vmess",
			"settings": map[string]any{"clients": []map[string]any{{"id": uHTTP, "email": cHTTP.item.ID}}},
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": "none",
				"tcpSettings": map[string]any{
					"header": map[string]any{
						"type": "http",
						"request": map[string]any{
							"version": "1.1",
							"method":  "GET",
							"path":    []string{"/"},
							"headers": map[string]any{
								"Host": []string{httpHost},
							},
						},
					},
				},
			},
		})

		// 18. VLESS + Plain WebSocket (No TLS) — direct (or via CF HTTP if CF CDN enabled!)
		uPWS := labNewUUID()
		pwsHost := addrHost
		pwsHdrHost := httpHost
		pwsLabel := fmt.Sprintf("18-Plain-VLESS-WS-NoTLS-%d", plainWSPort)
		if req.IncludeCDN && req.CDNDomain != "" {
			pwsHost = req.CDNDomain
			if req.CleanCFIP != "" {
				pwsHost = req.CleanCFIP
			}
			pwsHdrHost = req.CDNDomain
			pwsLabel = fmt.Sprintf("18-CF-HTTP-WS-NoTLS-%d", plainWSPort)
		}
		cPWS := addCfg(DirectLabConfigItem{
			ID:        "c18-plain-ws",
			Name:      pwsLabel,
			Category:  "plain",
			Protocol:  "vless",
			Transport: "ws",
			Security:  "none",
			Port:      plainWSPort,
			SNI:       pwsHdrHost,
			Path:      plainWSPath,
			Recipe:    fmt.Sprintf("3X-UI: VLESS · WebSocket · No TLS · Port %d · Host %s · Path %s", plainWSPort, pwsHdrHost, plainWSPath),
			URI: fmt.Sprintf("vless://%s@%s:%d?type=ws&security=none&host=%s&path=%s#%s",
				uPWS, pwsHost, plainWSPort, url.QueryEscape(pwsHdrHost), url.QueryEscape(plainWSPath), url.QueryEscape(pwsLabel)),
		})
		inbounds = append(inbounds, map[string]any{
			"tag":            cPWS.item.ID,
			"listen":         "0.0.0.0",
			"port":           plainWSPort,
			"protocol":       "vless",
			"settings":       map[string]any{"clients": []map[string]any{{"id": uPWS, "email": cPWS.item.ID}}, "decryption": "none"},
			"streamSettings": map[string]any{"network": "ws", "security": "none", "wsSettings": map[string]any{"path": plainWSPath}},
		})

		// 19. Shadowsocks-2022 baseline
		ssKey := labNewSS2022Key()
		ssName := fmt.Sprintf("19-Shadowsocks-2022-%d", ssPort)
		ssAuth := base64.StdEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:" + ssKey))
		cSS := addCfg(DirectLabConfigItem{
			ID:        "c19-ss2022",
			Name:      ssName,
			Category:  "plain",
			Protocol:  "shadowsocks",
			Transport: "tcp",
			Security:  "none",
			Port:      ssPort,
			Recipe:    fmt.Sprintf("3X-UI: Shadowsocks · 2022-blake3-aes-128-gcm · Port %d", ssPort),
			URI:       fmt.Sprintf("ss://%s@%s:%d#%s", ssAuth, addrHost, ssPort, url.QueryEscape(ssName)),
		})
		inbounds = append(inbounds, map[string]any{
			"tag":      cSS.item.ID,
			"listen":   "0.0.0.0",
			"port":     ssPort,
			"protocol": "shadowsocks",
			"settings": map[string]any{
				"method":   "2022-blake3-aes-128-gcm",
				"password": ssKey,
				"network":  "tcp,udp",
				"email":    cSS.item.ID,
			},
		})
	}

	// ---- Group E: UDP mKCP with Header Obfuscation ----
	// Xray >= 26.6.1 migrated mKCP header & seed from kcpSettings to
	// streamSettings.finalmask.udp ("mkcp-legacy"). We emit the exact right
	// server schema for the detected Xray version AND include both legacy
	// headerType/seed and fm= params on the share URI so both Xray 25.x and
	// Xray 26.x clients match the wire format bit-for-bit.
	if req.IncludeUDP {
		useFinalMask := xrayUsesMKCPLegacyFinalMask(xrayVer)
		type kcpVariant struct {
			id      string
			num     int
			hdrType string
			fmHdr   string
			label   string
		}
		variants := []kcpVariant{
			{id: "c20-udp-mkcp-wg", num: 20, hdrType: "wireguard", fmHdr: "wireguard", label: "WireGuard"},
			{id: "c21-udp-mkcp-dtls", num: 21, hdrType: "dtls", fmHdr: "dtls", label: "DTLS"},
			{id: "c22-udp-mkcp-wechat", num: 22, hdrType: "wechat-video", fmHdr: "wechat", label: "WeChat"},
			{id: "c23-udp-mkcp-srtp", num: 23, hdrType: "srtp", fmHdr: "srtp", label: "SRTP"},
		}
		for i, v := range variants {
			kp := kcpPorts[i]
			uKCP := labNewUUID()
			seed := labRandHex(6)
			kName := fmt.Sprintf("%02d-UDP-mKCP-%s-%d", v.num, v.label, kp)
			kcpSettings := map[string]any{
				"mtu":              1350,
				"tti":              20,
				"uplinkCapacity":   12,
				"downlinkCapacity": 100,
				"congestion":       false,
				"readBufferSize":   2,
				"writeBufferSize":  2,
			}
			ss := map[string]any{
				"network":     "kcp",
				"security":    "none",
				"kcpSettings": kcpSettings,
			}
			fmQuery := ""
			if useFinalMask {
				// finalmask.udp applies masks from index 0 (innermost) to last (outermost).
				// Putting seed (AES-128-GCM) first and fake header (wireguard/dtls/wechat/srtp)
				// second puts the protocol header at byte 0 of the UDP packet — matching
				// classic Xray <= 26.5 kcpSettings (header + seed) bit-for-bit on the wire!
				fmObj := map[string]any{
					"udp": []map[string]any{
						{"type": "mkcp-legacy", "settings": map[string]any{"value": seed}},
						{"type": "mkcp-legacy", "settings": map[string]any{"header": v.fmHdr}},
					},
				}
				ss["finalmask"] = fmObj
				if fmRaw, merr := json.Marshal(fmObj); merr == nil {
					fmQuery = "&fm=" + url.QueryEscape(string(fmRaw))
				}
			} else {
				kcpSettings["header"] = map[string]any{"type": v.hdrType}
				kcpSettings["seed"] = seed
			}
			cKCP := addCfg(DirectLabConfigItem{
				ID:        v.id,
				Name:      kName,
				Category:  "udp-mkcp",
				Protocol:  "vless",
				Transport: "kcp-" + v.hdrType,
				Security:  "none",
				Port:      kp,
				Recipe:    fmt.Sprintf("3X-UI: VLESS · mKCP (UDP) · Header %s (%s) · Seed %s · No TLS · Port %d", v.label, v.hdrType, seed, kp),
				URI: fmt.Sprintf("vless://%s@%s:%d?encryption=none&type=kcp&security=none&headerType=%s&seed=%s%s#%s",
					uKCP, addrHost, kp, url.QueryEscape(v.hdrType), url.QueryEscape(seed), fmQuery, url.QueryEscape(kName)),
			})
			inbounds = append(inbounds, map[string]any{
				"tag":      cKCP.item.ID,
				"listen":   "0.0.0.0",
				"port":     kp,
				"protocol": "vless",
				"settings": map[string]any{
					"clients":    []map[string]any{{"id": uKCP, "email": cKCP.item.ID}},
					"decryption": "none",
				},
				"streamSettings": ss,
			})
		}
	}

	// ---- Group F: XHTTP Asymmetric Dual-Path (downloadSettings · 3X-UI Compatible) ----
	// Both upload and download MUST land on the same Xray XHTTP inbound so they
	// share the in-memory session table (xhttp-tls-hub handles both Direct TLS
	// and CF CDN via our SAN cert; Reality XHTTP handles Reality split-stream).
	cfConnectPlain := req.CDNDomain
	if req.CleanCFIP != "" {
		cfConnectPlain = labCleanHostAddr(req.CleanCFIP)
	}
	directSelfSigned := certSource == "self-signed"
	if xhttpNet == "xhttp" {
		makeTLSDownSettings := func(addr, sni string, insecure bool) map[string]any {
			tlsSet := map[string]any{
				"serverName":  sni,
				"fingerprint": "chrome",
				"alpn":        []string{"h2", "http/1.1"},
			}
			if insecure {
				tlsSet["allowInsecure"] = true
			}
			return map[string]any{
				"address":     addr,
				"port":        xhttpPort,
				"network":     "xhttp",
				"security":    "tls",
				"tlsSettings": tlsSet,
				"xhttpSettings": map[string]any{
					"path": xhttpPath,
					"host": sni,
					"mode": "auto",
				},
			}
		}
		makeRealityDownSettings := func() map[string]any {
			return map[string]any{
				"address":  labCleanHostAddr(req.ServerAddr),
				"port":     httpsPort,
				"network":  "xhttp",
				"security": "reality",
				"realitySettings": map[string]any{
					"serverName":  snis[1],
					"fingerprint": "chrome",
					"publicKey":   realityPubKey,
					"shortId":     realitySID,
				},
				"xhttpSettings": map[string]any{
					"path": xhttpPath,
					"mode": "auto",
				},
			}
		}

		// 24. Upload via CF CDN XHTTP -> Download via Direct Real TLS XHTTP (same xhttp-tls-hub!)
		if cdnXHSettings != nil && directXHSettings != nil && req.CDNDomain != "" && req.DirectDomain != "" {
			uDual := labNewUUID()
			dName := fmt.Sprintf("24-DualPath-CF-Up-Direct-Down-%d", xhttpPort)
			cDual := addCfg(DirectLabConfigItem{
				ID:        "c24-xhttp-dual-cf-direct",
				Name:      dName,
				Category:  "xhttp-dual",
				Protocol:  "vless",
				Transport: "xhttp-dual",
				Security:  "tls",
				Port:      xhttpPort,
				SNI:       req.CDNDomain + " / " + req.DirectDomain,
				Path:      xhttpPath,
				Recipe:    fmt.Sprintf("3X-UI: VLESS · XHTTP Dual-Path (shared SAN TLS inbound) · Upload CF CDN (%s:%d, stream-up) -> Download Direct TLS (%s:%d, auto) · Path %s", req.CDNDomain, xhttpPort, req.DirectDomain, xhttpPort, xhttpPath),
				URI:       buildXHTTPDualPathURI(uDual, cfConnectPlain, xhttpPort, "tls", req.CDNDomain, xhttpPath, "", "", false, makeTLSDownSettings(req.DirectDomain, req.DirectDomain, directSelfSigned), dName),
			})
			appendInboundClient(tlsXHTTPHubSettings, uDual, cDual.item.ID)
			if tlsXHTTPHubTarget != nil {
				tlsXHTTPHubTarget.hits = append(tlsXHTTPHubTarget.hits, cDual)
			}
		}

		// 25. Upload via Direct Real TLS XHTTP -> Download via CF CDN XHTTP (same xhttp-tls-hub!)
		if cdnXHSettings != nil && directXHSettings != nil && req.CDNDomain != "" && req.DirectDomain != "" {
			uDual := labNewUUID()
			dName := fmt.Sprintf("25-DualPath-Direct-Up-CF-Down-%d", xhttpPort)
			cDual := addCfg(DirectLabConfigItem{
				ID:        "c25-xhttp-dual-direct-cf",
				Name:      dName,
				Category:  "xhttp-dual",
				Protocol:  "vless",
				Transport: "xhttp-dual",
				Security:  "tls",
				Port:      xhttpPort,
				SNI:       req.DirectDomain + " / " + req.CDNDomain,
				Path:      xhttpPath,
				Recipe:    fmt.Sprintf("3X-UI: VLESS · XHTTP Dual-Path (shared SAN TLS inbound) · Upload Direct TLS (%s:%d, stream-up) -> Download CF CDN (%s:%d, auto) · Path %s", req.DirectDomain, xhttpPort, req.CDNDomain, xhttpPort, xhttpPath),
				URI:       buildXHTTPDualPathURI(uDual, req.DirectDomain, xhttpPort, "tls", req.DirectDomain, xhttpPath, "", "", directSelfSigned, makeTLSDownSettings(cfConnectPlain, req.CDNDomain, false), dName),
			})
			appendInboundClient(tlsXHTTPHubSettings, uDual, cDual.item.ID)
			if tlsXHTTPHubTarget != nil {
				tlsXHTTPHubTarget.hits = append(tlsXHTTPHubTarget.hits, cDual)
			}
		}

		// 26. Split-Stream Reality XHTTP (separate upload stream-up & download auto TLS streams)
		if realityXHSettings != nil {
			uDual := labNewUUID()
			dName := fmt.Sprintf("26-DualPath-Reality-Split-%d", httpsPort)
			cDual := addCfg(DirectLabConfigItem{
				ID:        "c26-xhttp-dual-reality-split",
				Name:      dName,
				Category:  "xhttp-dual",
				Protocol:  "vless",
				Transport: "xhttp-dual",
				Security:  "reality",
				Port:      httpsPort,
				SNI:       snis[1],
				Path:      xhttpPath,
				Recipe:    fmt.Sprintf("3X-UI: VLESS · XHTTP Split-Stream · Reality (%s:%d) · Upload stream-up + separate Download stream (downloadSettings) · Path %s", snis[1], httpsPort, xhttpPath),
				URI:       buildXHTTPDualPathURI(uDual, labCleanHostAddr(req.ServerAddr), httpsPort, "reality", snis[1], xhttpPath, realityPubKey, realitySID, false, makeRealityDownSettings(), dName),
			})
			appendInboundClient(realityXHSettings, uDual, cDual.item.ID)
			if t := primaryRoutes[snis[1]]; t != nil {
				t.hits = append(t.hits, cDual)
			}
		}
	}

	// ---- Group G: Client-Side TLS Fragmentation (tlshello 10-20 / 10-20 · Included in Main 1-Link Sub!) ----
	var fragProfiles []map[string]any
	if req.IncludeFragment {
		addFrag := func(id, name, addr string, port int, transport, sni, path string, insecure bool, targetSettings map[string]any, routeTarget *labSNITarget) {
			if targetSettings == nil || port <= 0 {
				return
			}
			uFrag := labNewUUID()
			prof := buildLabFragmentProfileJSON(name, addr, port, uFrag, transport, sni, path, insecure)
			fragProfiles = append(fragProfiles, prof)

			// Emit standard VLESS URI with &fragment=10-20,10-20,tlshello so ALL
			// configs (including Fragment!) import together in ONE single sub link.
			q := url.Values{}
			q.Set("type", transport)
			q.Set("security", "tls")
			q.Set("sni", sni)
			q.Set("host", sni)
			q.Set("path", path)
			q.Set("fp", "chrome")
			if transport == "xhttp" {
				q.Set("mode", "auto")
			}
			if insecure {
				q.Set("allowInsecure", "1")
			}
			q.Set("fragment", "10-20,10-20,tlshello")
			hostDisp := addr
			if ip := net.ParseIP(hostDisp); ip != nil && ip.To4() == nil {
				hostDisp = "[" + hostDisp + "]"
			}
			fragURI := fmt.Sprintf("vless://%s@%s:%d?%s#%s", uFrag, hostDisp, port, q.Encode(), url.QueryEscape(name))

			cFrag := addCfg(DirectLabConfigItem{
				ID:        id,
				Name:      name,
				Category:  "tls-fragment",
				Protocol:  "vless",
				Transport: transport + "+frag",
				Security:  "tls-fragment",
				Port:      port,
				SNI:       sni,
				Path:      path,
				Recipe:    fmt.Sprintf("3X-UI: VLESS · %s · Real TLS · Port %d · SNI %s · Path %s + Client TLS Fragment (packets: tlshello, length: 10-20, interval: 10-20)", strings.ToUpper(transport), port, sni, path),
				URI:       fragURI,
			})
			appendInboundClient(targetSettings, uFrag, cFrag.item.ID)
			if routeTarget != nil {
				routeTarget.hits = append(routeTarget.hits, cFrag)
			}
		}
		if req.IncludeDirect && req.DirectDomain != "" {
			addFrag("c27-frag-direct-ws", fmt.Sprintf("27-Frag-Direct-TLS-WS-%d", httpsPort),
				req.DirectDomain, httpsPort, "ws", req.DirectDomain, wsPath, directSelfSigned,
				directWSSettings, primaryRoutes[req.DirectDomain])
			if xhttpNet == "xhttp" {
				addFrag("c28-frag-direct-xhttp", fmt.Sprintf("28-Frag-Direct-TLS-XHTTP-%d", xhttpPort),
					req.DirectDomain, xhttpPort, "xhttp", req.DirectDomain, xhttpPath, directSelfSigned,
					directXHSettings, xhttpRoutes[req.DirectDomain])
			}
		}
		if req.IncludeCDN && req.CDNDomain != "" {
			addFrag("c29-frag-cf-ws", fmt.Sprintf("29-Frag-CF-CDN-WS-%d", httpsPort),
				cfConnectPlain, httpsPort, "ws", req.CDNDomain, wsPath, false,
				cdnWSSettings, primaryRoutes[req.CDNDomain])
			if xhttpNet == "xhttp" {
				addFrag("c30-frag-cf-xhttp", fmt.Sprintf("30-Frag-CF-CDN-XHTTP-%d", xhttpPort),
					cfConnectPlain, xhttpPort, "xhttp", req.CDNDomain, xhttpPath, false,
					cdnXHSettings, xhttpRoutes[req.CDNDomain])
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())

	// Start isolated Xray process when any Xray inbound was built.
	var xrayCmd *exec.Cmd
	if len(inbounds) > 0 {
		xrayCfg := map[string]any{
			"log": map[string]any{
				"loglevel": "info",
				"access":   accessLogPath,
			},
			"inbounds": inbounds,
			"outbounds": []map[string]any{
				{"tag": "direct", "protocol": "freedom"},
				{"tag": "block", "protocol": "blackhole"},
			},
			"routing": map[string]any{
				"domainStrategy": "AsIs",
				"rules": []map[string]any{
					{
						"type":        "field",
						"ip":          []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7"},
						"outboundTag": "block",
					},
					{
						"type":        "field",
						"protocol":    []string{"bittorrent"},
						"outboundTag": "block",
					},
				},
			},
		}
		xrayCfgPath := filepath.Join(workDir, "xray.json")
		cfgBytes, err := json.MarshalIndent(xrayCfg, "", "  ")
		if err != nil {
			cancel()
			return empty, err
		}
		if err := os.WriteFile(xrayCfgPath, cfgBytes, 0o600); err != nil {
			cancel()
			return empty, fmt.Errorf("writing isolated xray.json: %w", err)
		}
		xrayCmd, err = labXrayStart(ctx, xrayBin, xrayCfgPath)
		if err != nil {
			cancel()
			return empty, err
		}
	}

	// ---- Group H: Next-Gen QUIC & Anti-DPI via Isolated sing-box (Hysteria2 + Port-Hop, TUIC v5, AnyTLS) ----
	var singboxCmd *exec.Cmd
	var singboxVer string
	var singboxLogPath string
	var hopRange *labPortHopRange
	if req.IncludeNextGen {
		sbBin, sbVer, sbErr := labSingBoxEnsure(ctx, confDir)
		if sbErr != nil {
			if len(inbounds) == 0 {
				cancel()
				return empty, fmt.Errorf("preparing sing-box for Next-Gen lab: %w", sbErr)
			}
			notes = append(notes, fmt.Sprintf("Next-Gen QUIC/AnyTLS skipped (%v); all Xray configs started normally.", sbErr))
		} else {
			sbCertFile, sbKeyFile := certFile, keyFile
			sbSNI := req.DirectDomain
			sbConnect := req.DirectDomain
			sbInsecure := directSelfSigned
			if sbSNI == "" || !needTLS {
				sbSNI = snis[0]
				sbConnect = addrHost
				sbCertFile = filepath.Join(workDir, "sb-cert.pem")
				sbKeyFile = filepath.Join(workDir, "sb-key.pem")
				if _, cerr := engine.EnsureCert(sbCertFile, sbKeyFile, sbSNI); cerr != nil {
					if len(inbounds) == 0 {
						cancel()
						return empty, fmt.Errorf("creating ephemeral sing-box cert: %w", cerr)
					}
					notes = append(notes, "Could not create temporary sing-box SSL cert; skipped Next-Gen group.")
					sbBin = ""
				}
				sbInsecure = true
			}
			if sbBin != "" {
				singboxLogPath = filepath.Join(workDir, "singbox.log")
				_ = os.WriteFile(singboxLogPath, nil, 0o600)
				sbJSON, sbTCP, sbUDP, sbHop, berr := buildLabSingBoxConfig(
					sbVer, singboxLogPath, sbCertFile, sbKeyFile, sbSNI, sbConnect, sbInsecure, usedPorts, addCfg,
				)
				if berr != nil {
					if len(inbounds) == 0 {
						cancel()
						return empty, berr
					}
					notes = append(notes, fmt.Sprintf("Next-Gen QUIC/AnyTLS config build error (%v); Xray configs active.", berr))
				} else {
					sbCfgPath := filepath.Join(workDir, "singbox.json")
					if werr := os.WriteFile(sbCfgPath, sbJSON, 0o600); werr != nil {
						if len(inbounds) == 0 {
							cancel()
							return empty, werr
						}
						notes = append(notes, fmt.Sprintf("Writing singbox.json failed (%v).", werr))
					} else if cmd, serr := labSingBoxStart(ctx, sbBin, sbCfgPath); serr != nil {
						if len(inbounds) == 0 {
							cancel()
							return empty, serr
						}
						notes = append(notes, fmt.Sprintf("Isolated sing-box failed to start (%v); Xray configs active.", serr))
					} else {
						singboxCmd = cmd
						singboxVer = sbVer
						openedPorts = append(openedPorts, sbTCP...)
						openedUDPPorts = append(openedUDPPorts, sbUDP...)
						hopRange = sbHop
					}
				}
			}
		}
	}

	// Build ONE unified base64 subscription containing ALL configs (including
	// TLS Fragment URIs, XHTTP Dual-Path, UDP mKCP, Hysteria2, TUIC, and AnyTLS).
	// Keep /sub-frag as an optional raw JSON-array fallback for power users.
	rawURIs := make([]string, 0, len(cfgs))
	for _, c := range cfgs {
		if c.item.URI != "" {
			rawURIs = append(rawURIs, c.item.URI)
		}
	}
	subText := base64.StdEncoding.EncodeToString([]byte(strings.Join(rawURIs, "\n")))

	// Collect unique SNI route groups so snapshot() avoids flagging untested
	// sibling configs as "Handshake Only" when another config on the same SNI
	// already passed live traffic.
	var routeGroups [][]*labConfigRuntime
	seenTarget := map[*labSNITarget]bool{}
	for _, m := range []map[string]*labSNITarget{primaryRoutes, xhttpRoutes, grpcRoutes, altRoutes} {
		for _, t := range m {
			if t == nil || seenTarget[t] || len(t.hits) == 0 {
				continue
			}
			seenTarget[t] = true
			routeGroups = append(routeGroups, t.hits)
		}
	}

	var fragSubJSON string
	if len(fragProfiles) > 0 {
		if b, merr := json.MarshalIndent(fragProfiles, "", "  "); merr == nil {
			fragSubJSON = string(b)
		}
	}

	// Determine public Guest URL & Subscription URLs (prefers CF CDN domain so
	// testers can open it even if the direct Foreign IP is blocked in their city!).
	portSuffix := ""
	if httpsPort != 443 {
		portSuffix = ":" + strconv.Itoa(httpsPort)
	}
	var guestURL, subURL, fragSubURL string
	if req.IncludeCDN && req.CDNDomain != "" {
		guestURL = "https://" + req.CDNDomain + portSuffix + "/lab/" + req.GuestToken
		subURL = guestURL + "/sub"
		if fragSubJSON != "" {
			fragSubURL = guestURL + "/sub-frag"
		}
	} else if req.IncludeDirect && req.DirectDomain != "" {
		guestURL = "https://" + req.DirectDomain + portSuffix + "/lab/" + req.GuestToken
		subURL = guestURL + "/sub"
		if fragSubJSON != "" {
			fragSubURL = guestURL + "/sub-frag"
		}
	}

	var portHopStr string
	if hopRange != nil {
		portHopStr = fmt.Sprintf("%d-%d", hopRange.Start, hopRange.End)
	}

	now := time.Now().UTC()
	inst := &directLabInstance{
		confDir:         confDir,
		sessionID:       req.SessionID,
		guestToken:      req.GuestToken,
		workDir:         workDir,
		accessLog:       accessLogPath,
		singboxLog:      singboxLogPath,
		startedAt:       now,
		expiresAt:       now.Add(time.Duration(req.TTLSeconds) * time.Second),
		xrayPath:        xrayBin,
		xrayVersion:     xrayVer,
		singboxVersion:  singboxVer,
		httpsPort:       httpsPort,
		httpPort:        plainHTTPPort,
		openPorts:       openedPorts,
		openUDPPorts:    openedUDPPorts,
		portHopRange:    portHopStr,
		directDomain:    req.DirectDomain,
		cdnDomain:       req.CDNDomain,
		cleanCFIP:       req.CleanCFIP,
		certSource:      certSource,
		guestURL:        guestURL,
		subURL:          subURL,
		fragSubURL:      fragSubURL,
		notes:           notes,
		configs:         cfgs,
		byID:            byID,
		routeGroups:     routeGroups,
		subText:         subText,
		fragSubJSON:     fragSubJSON,
		rawURIs:         rawURIs,
		visitors:        map[string]*DirectLabVisitor{},
		peerByLocalPort: map[int]string{},
		cancel:          cancel,
		listeners:       listeners,
		xrayCmd:         xrayCmd,
		singboxCmd:      singboxCmd,
	}

	// Start local Decoy Website + Zero-Login Guest Test Portal on guestLn.
	guestSrv = &http.Server{
		Handler:           inst.guestHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	inst.guestSrv = guestSrv
	go func() { _ = guestSrv.Serve(guestLn) }()

	// Launch SNI multiplexers on the public TLS listeners.
	defaultPrimary := primaryRoutes[req.DirectDomain]
	if defaultPrimary == nil {
		defaultPrimary = primaryRoutes[req.CDNDomain]
	}
	if defaultPrimary == nil && len(snis) > 0 {
		defaultPrimary = primaryRoutes[snis[0]]
	}
	go serveLabSNIMux(ctx, httpsLn, primaryRoutes, defaultPrimary, inst.recordLocalPeerIP)
	if xhttpLn != nil {
		go serveLabSNIMux(ctx, xhttpLn, xhttpRoutes, xhttpRoutes[req.DirectDomain], inst.recordLocalPeerIP)
	}
	if grpcLn != nil {
		go serveLabSNIMux(ctx, grpcLn, grpcRoutes, grpcRoutes[req.DirectDomain], inst.recordLocalPeerIP)
	}
	if altTLSLn != nil {
		defAlt := altRoutes[req.DirectDomain]
		if defAlt == nil && len(snis) > 0 {
			defAlt = altRoutes[snis[0]]
		}
		go serveLabSNIMux(ctx, altTLSLn, altRoutes, defAlt, inst.recordLocalPeerIP)
	}

	// Open temporary firewall ports + UDP port-hopping NAT rules (real Linux root host only).
	labFirewallOpen(confDir, req.SessionID, openedPorts, openedUDPPorts)
	labFirewallOpenPortHop(confDir, req.SessionID, hopRange)

	// Schedule guaranteed agent-side self-destruct timer (even if panel disconnects!).
	inst.timer = time.AfterFunc(time.Duration(req.TTLSeconds)*time.Second, func() {
		log.Printf("[direct-lab] session %s expired; stopping and wiping ephemeral certs & configs", inst.sessionID)
		stopDirectLabInstance(inst)
	})

	directLabMu.Lock()
	activeLab = inst
	directLabMu.Unlock()

	cleanupOnErr = false
	log.Printf("[direct-lab] started session %s (%d configs, https=:%d, ttl=%ds, cert=%s)",
		inst.sessionID, len(cfgs), httpsPort, req.TTLSeconds, certSource)
	return inst.snapshot(), nil
}

// StopDirectLab stops the active lab session (if any), kills isolated xray,
// closes temporary firewall rules, and wipes all ephemeral SSL certs & files.
func StopDirectLab() bool {
	directLabMu.Lock()
	inst := activeLab
	directLabMu.Unlock()
	if inst == nil {
		return false
	}
	return stopDirectLabInstance(inst)
}

func stopDirectLabInstance(inst *directLabInstance) bool {
	inst.mu.Lock()
	if inst.stopped {
		inst.mu.Unlock()
		return false
	}
	inst.stopped = true
	if inst.timer != nil {
		inst.timer.Stop()
	}
	cancel := inst.cancel
	gs := inst.guestSrv
	lns := inst.listeners
	cmd := inst.xrayCmd
	sbCmd := inst.singboxCmd
	workDir := inst.workDir
	confDir := inst.confDir
	sid := inst.sessionID
	inst.mu.Unlock()

	directLabMu.Lock()
	if activeLab == inst {
		activeLab = nil
	}
	directLabMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if gs != nil {
		_ = gs.Close()
	}
	for _, ln := range lns {
		_ = ln.Close()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if sbCmd != nil && sbCmd.Process != nil {
		_ = sbCmd.Process.Kill()
	}
	labFirewallClose(confDir, sid)
	if workDir != "" {
		_ = os.RemoveAll(workDir)
	}
	log.Printf("[direct-lab] stopped session %s and wiped %s", sid, workDir)
	return true
}

// GetDirectLabStatus returns the live snapshot of the active lab session,
// including parsed Xray access-log traffic hits and visitor tags.
func GetDirectLabStatus() DirectLabStatus {
	directLabMu.Lock()
	inst := activeLab
	directLabMu.Unlock()
	if inst == nil {
		return DirectLabStatus{Active: false}
	}
	return inst.snapshot()
}

// GetDirectLabSub returns the base64 subscription text for a matching token
// (used when the panel serves the fallback guest portal).
func GetDirectLabSub(guestToken, clientIP string) (string, bool) {
	directLabMu.Lock()
	inst := activeLab
	directLabMu.Unlock()
	if inst == nil {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(inst.guestToken), []byte(guestToken)) != 1 {
		return "", false
	}
	inst.recordVisitor(clientIP, "", true)
	return inst.subText, true
}

// GetDirectLabFragSub returns the JSON-array subscription of client-side TLS
// Fragmentation profiles for a matching guest token.
func GetDirectLabFragSub(guestToken, clientIP string) (string, bool) {
	directLabMu.Lock()
	inst := activeLab
	directLabMu.Unlock()
	if inst == nil || inst.fragSubJSON == "" {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(inst.guestToken), []byte(guestToken)) != 1 {
		return "", false
	}
	inst.recordVisitor(clientIP, "", true)
	return inst.fragSubJSON, true
}

// TagDirectLabVisitor lets a tester record a human label (e.g. "Shiraz - MTN").
func TagDirectLabVisitor(guestToken, clientIP, label string) bool {
	directLabMu.Lock()
	inst := activeLab
	directLabMu.Unlock()
	if inst == nil {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(inst.guestToken), []byte(guestToken)) != 1 {
		return false
	}
	label = strings.TrimSpace(label)
	if len(label) > 64 {
		label = label[:64]
	}
	inst.recordVisitor(clientIP, label, false)
	return true
}

func (inst *directLabInstance) recordVisitor(ip, label string, subFetch bool) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		ip = "unknown"
	}
	now := time.Now().UTC().Format(time.RFC3339)
	inst.mu.Lock()
	defer inst.mu.Unlock()
	v := inst.visitors[ip]
	if v == nil {
		v = &DirectLabVisitor{IP: ip, FirstAt: now, LastAt: now}
		inst.visitors[ip] = v
	}
	v.LastAt = now
	if label != "" {
		v.Label = label
	}
	if subFetch {
		v.SubFetches++
	}
}

func (inst *directLabInstance) recordLocalPeerIP(localPort int, peerIP string) {
	if localPort <= 0 || peerIP == "" {
		return
	}
	inst.peerMu.Lock()
	if inst.peerByLocalPort == nil {
		inst.peerByLocalPort = map[int]string{}
	}
	inst.peerByLocalPort[localPort] = peerIP
	inst.peerMu.Unlock()
}

func (inst *directLabInstance) lookupLocalPeerIP(localPort int) string {
	if localPort <= 0 {
		return ""
	}
	inst.peerMu.Lock()
	ip := inst.peerByLocalPort[localPort]
	inst.peerMu.Unlock()
	return ip
}

var (
	xrayAccessEmailRe = regexp.MustCompile(`email:\s*([A-Za-z0-9._-]+)`)
	xrayAccessFromRe  = regexp.MustCompile(`from\s+(?:tcp:|udp:)?(\[[^\]]+\]|[^:\s]+):([0-9]+)`)
)

func (inst *directLabInstance) parseAccessLogLocked() map[string]labLogStat {
	out := map[string]labLogStat{}
	f, err := os.Open(inst.accessLog)
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 512*1024)
		for sc.Scan() {
			line := sc.Text()
			if !strings.Contains(line, "accepted") {
				continue
			}
			em := xrayAccessEmailRe.FindStringSubmatch(line)
			if len(em) != 2 {
				continue
			}
			id := em[1]
			cur := out[id]
			cur.hits++
			if fm := xrayAccessFromRe.FindStringSubmatch(line); len(fm) == 3 {
				ip := strings.Trim(fm[1], "[]")
				if ip == "127.0.0.1" || ip == "::1" {
					if lport, perr := strconv.Atoi(fm[2]); perr == nil {
						if realIP := inst.lookupLocalPeerIP(lport); realIP != "" {
							ip = realIP
						}
					}
				}
				if ip != "" && !slices.Contains(cur.ips, ip) && len(cur.ips) < 32 {
					cur.ips = append(cur.ips, ip)
				}
			}
			if len(line) >= 19 {
				cur.lastHit = line[:19]
			}
			out[id] = cur
		}
	}
	parseSingBoxLog(inst.singboxLog, out)
	return out
}

func (inst *directLabInstance) snapshot() DirectLabStatus {
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if inst.stopped {
		return DirectLabStatus{Active: false}
	}
	logStats := inst.parseAccessLogLocked()

	// Determine which shared-SNI route groups already have a working sibling so
	// untested configs sharing that same SNI don't falsely show "Handshake Only".
	siblingWorked := map[*labConfigRuntime]bool{}
	for _, grp := range inst.routeGroups {
		if len(grp) <= 1 {
			continue
		}
		anyHit := false
		for _, member := range grp {
			if ls, ok := logStats[member.item.ID]; ok && ls.hits > 0 {
				anyHit = true
				break
			}
		}
		if anyHit {
			for _, member := range grp {
				siblingWorked[member] = true
			}
		}
	}

	items := make([]DirectLabConfigItem, 0, len(inst.configs))
	for _, rt := range inst.configs {
		it := rt.item
		it.Handshakes = rt.handshakes.Load()
		if ls, ok := logStats[it.ID]; ok {
			it.TrafficHits = ls.hits
			it.UniqueIPs = ls.ips
			it.LastHit = ls.lastHit
		}
		switch {
		case it.TrafficHits > 0:
			it.Status = "working"
		case it.Handshakes > 0 && !siblingWorked[rt]:
			it.Status = "handshake_only"
		default:
			it.Status = "untested"
		}
		items = append(items, it)
	}
	visitors := make([]DirectLabVisitor, 0, len(inst.visitors))
	for _, v := range inst.visitors {
		visitors = append(visitors, *v)
	}
	rem := int(time.Until(inst.expiresAt).Seconds())
	if rem < 0 {
		rem = 0
	}
	return DirectLabStatus{
		Active:         true,
		SessionID:      inst.sessionID,
		GuestToken:     inst.guestToken,
		StartedAt:      inst.startedAt.Format(time.RFC3339),
		ExpiresAt:      inst.expiresAt.Format(time.RFC3339),
		RemainingSec:   rem,
		XrayPath:       inst.xrayPath,
		XrayVersion:    inst.xrayVersion,
		SingBoxVersion: inst.singboxVersion,
		HTTPSPort:      inst.httpsPort,
		HTTPPort:       inst.httpPort,
		OpenPorts:      append([]int(nil), inst.openPorts...),
		OpenUDPPorts:   append([]int(nil), inst.openUDPPorts...),
		PortHopRange:   inst.portHopRange,
		DirectDomain:   inst.directDomain,
		CDNDomain:      inst.cdnDomain,
		CleanCFIP:      inst.cleanCFIP,
		CertSource:     inst.certSource,
		GuestURL:       inst.guestURL,
		SubURL:         inst.subURL,
		FragSubURL:     inst.fragSubURL,
		Notes:          append([]string(nil), inst.notes...),
		Configs:        items,
		Visitors:       visitors,
	}
}

// ---------------------------------------------------------------------------
// Built-In Decoy Website + Zero-Login Guest Test Portal (CSP-clean)
// ---------------------------------------------------------------------------

func realClientIP(r *http.Request) string {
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

func (inst *directLabInstance) guestHandler() http.Handler {
	prefix := "/lab/" + inst.guestToken
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")

		// Subscription endpoint: GET /lab/<token>/sub
		if r.URL.Path == prefix+"/sub" {
			ip := realClientIP(r)
			inst.recordVisitor(ip, "", true)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
			titleB64 := base64.StdEncoding.EncodeToString([]byte("Direct-Lab-" + inst.sessionID))
			w.Header().Set("Profile-Title", "base64:"+titleB64)
			w.Header().Set("Profile-Update-Interval", "1")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, inst.subText)
			return
		}

		// TLS Fragmentation JSON Subscription endpoint: GET /lab/<token>/sub-frag
		if r.URL.Path == prefix+"/sub-frag" {
			if inst.fragSubJSON == "" {
				http.NotFound(w, r)
				return
			}
			ip := realClientIP(r)
			inst.recordVisitor(ip, "", true)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
			titleB64 := base64.StdEncoding.EncodeToString([]byte("Direct-Lab-Fragment-" + inst.sessionID))
			w.Header().Set("Profile-Title", "base64:"+titleB64)
			w.Header().Set("Profile-Update-Interval", "1")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, inst.fragSubJSON)
			return
		}

		// QR Code SVG endpoint: GET /lab/<token>/qr.svg and /lab/<token>/qr-frag.svg
		if r.URL.Path == prefix+"/qr.svg" || r.URL.Path == prefix+"/qr-frag.svg" {
			targetURL := buildRequestSubURL(r, inst.guestToken)
			if strings.HasSuffix(r.URL.Path, "/qr-frag.svg") {
				targetURL = strings.TrimSuffix(targetURL, "/sub") + "/sub-frag"
			}
			svg, err := GenerateQRSVG(targetURL)
			if err != nil {
				http.Error(w, "qr error", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
			_, _ = io.WriteString(w, svg)
			return
		}

		// Optional tester label submission: POST /lab/<token>/tag
		if r.URL.Path == prefix+"/tag" && r.Method == http.MethodPost {
			_ = r.ParseForm()
			lbl := strings.TrimSpace(r.FormValue("label"))
			ip := realClientIP(r)
			inst.recordVisitor(ip, lbl, false)
			http.Redirect(w, r, prefix+"?saved=1", http.StatusSeeOther)
			return
		}

		// Guest Test Page: GET /lab/<token>
		if r.URL.Path == prefix || r.URL.Path == prefix+"/" {
			ip := realClientIP(r)
			inst.recordVisitor(ip, "", false)
			subURL := buildRequestSubURL(r, inst.guestToken)
			snap := inst.snapshot()
			RenderGuestLabPage(w, snap, subURL, ip, r.URL.Query().Get("saved") == "1", prefix)
			return
		}

		// Everything else (including GET /): convincing Decoy HTTPS Website!
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, decoyWebsiteHTML)
	})
}

func buildRequestSubURL(r *http.Request, guestToken string) string {
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return "/lab/" + guestToken + "/sub"
	}
	return "https://" + host + "/lab/" + guestToken + "/sub"
}

// RenderGuestLabPage renders a clean, zero-login, CSP-safe (zero inline script!)
// mobile-friendly guest network test page usable on both the Foreign decoy
// domain and the Panel fallback route.
func RenderGuestLabPage(w http.ResponseWriter, snap DirectLabStatus, subURL, clientIP string, saved bool, basePrefix string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")

	working := 0
	fragCount := 0
	for _, c := range snap.Configs {
		if c.Status == "working" {
			working++
		}
		if c.Category == "tls-fragment" {
			fragCount++
		}
	}
	remMin := (snap.RemainingSec + 59) / 60
	if remMin < 1 {
		remMin = 1
	}
	escSub := html.EscapeString(subURL)
	escIP := html.EscapeString(clientIP)
	v2rayNGDeep := "v2rayng://install-config?url=" + url.QueryEscape(subURL)
	hiddifyDeep := "hiddify://import/" + subURL
	streisandDeep := "streisand://import/" + subURL

	fragCard := ""
	if fragCount > 0 || snap.FragSubURL != "" {
		fSub := snap.FragSubURL
		if fSub == "" && strings.HasSuffix(subURL, "/sub") {
			fSub = strings.TrimSuffix(subURL, "/sub") + "/sub-frag"
		}
		if fSub != "" {
			escFSub := html.EscapeString(fSub)
			fragCard = fmt.Sprintf(`
  <details class="card">
    <summary><strong>Optional: Raw Xray JSON Fragment Subscription (%d profiles)</strong></summary>
    <p>TLS Fragment configs are <strong>already included</strong> in the single link above (via <code>fragment=10-20,10-20,tlshello</code>). Only use this JSON-array link if your app requires raw Xray JSON profiles:</p>
    <textarea rows="2" readonly>%s</textarea>
  </details>`,
				fragCount, escFSub)
		}
	}

	savedBanner := ""
	if saved {
		savedBanner = `<div class="banner ok">Location / ISP tag saved! Now import the subscription below and tap <strong>Test All (Real Delay)</strong>.</div>`
	}

	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Network Compatibility Test</title>
<style>
:root{color-scheme:light dark;--bg:#f1f5f9;--card:#ffffff;--text:#0f172a;--muted:#475569;--line:#cbd5e1;--accent:#0284c7;--ok:#047857;--okbg:#ecfdf5}
@media(prefers-color-scheme:dark){:root{--bg:#0b1120;--card:#111827;--text:#f8fafc;--muted:#94a3b8;--line:#1f2937;--accent:#38bdf8;--ok:#34d399;--okbg:rgba(52,211,153,.14)}}
*{box-sizing:border-box}body{margin:0;padding:18px;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}
.wrap{max-width:600px;margin:0 auto;display:grid;gap:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px}
h1{margin:0 0 6px;font-size:1.3rem}h2{margin:0 0 8px;font-size:1rem}p{margin:0 0 10px;color:var(--muted);font-size:.92rem}
.meta{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}.pill{font-size:.8rem;padding:4px 10px;border-radius:999px;border:1px solid var(--line);font-weight:600}
.pill.ok{background:var(--okbg);color:var(--ok);border-color:transparent}
.qr{display:flex;justify-content:center;padding:12px;background:#fff;border-radius:12px;border:1px solid var(--line);margin:10px 0}
.qr img{width:200px;height:200px;display:block}
input,textarea{width:100%%;padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:transparent;color:var(--text);font:inherit}
textarea{font-family:ui-monospace,Consolas,monospace;font-size:.82rem;resize:none}
.btns{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
a.btn,button.btn{display:inline-flex;align-items:center;justify-content:center;padding:9px 14px;border-radius:10px;border:1px solid var(--line);background:var(--card);color:var(--text);text-decoration:none;font-weight:600;font-size:.88rem;cursor:pointer}
a.btn.primary,button.btn.primary{background:var(--accent);color:#fff;border-color:transparent}
.row{display:flex;gap:8px}.row input{flex:1}
ol{margin:0;padding-left:20px;color:var(--muted);font-size:.9rem}li{margin:4px 0}
.banner.ok{padding:10px 12px;border-radius:10px;background:var(--okbg);color:var(--ok);font-size:.88rem;margin-bottom:10px}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Direct Network Compatibility Test</h1>
    <p>Temporary isolated test session. Turn your <strong>VPN OFF</strong> before testing so your real ISP route is measured.</p>
    <div class="meta">
      <span class="pill">Your IP: %s</span>
      <span class="pill">%d configs ready</span>
      <span class="pill ok">%d verified working</span>
      <span class="pill">Expires in ~%d min</span>
    </div>
  </div>

  <div class="card">
    <h2>Step 1 — Tag Your City &amp; ISP (Optional)</h2>
    %s
    <form method="post" action="%s/tag" class="row">
      <input name="label" maxlength="64" placeholder="e.g. Shiraz - MTN Irancell, Tehran - MCI...">
      <button type="submit" class="btn">Save Tag</button>
    </form>
  </div>

  <div class="card">
    <h2>Step 2 — Import &amp; Run "Test All"</h2>
    <div class="qr"><img src="%s/qr.svg" alt="Subscription QR Code"></div>
    <textarea rows="2" readonly>%s</textarea>
    <div class="btns">
      <a class="btn primary" href="%s">Open in v2rayNG</a>
      <a class="btn" href="%s">Open in Hiddify</a>
      <a class="btn" href="%s">Open in Streisand</a>
      <a class="btn" href="%s">Refresh Status</a>
    </div>
  </div>
%s
  <div class="card">
    <h2>How to Test (30 Seconds)</h2>
    <ol>
      <li>Turn your existing VPN <strong>OFF</strong> (use your real ISP / mobile data).</li>
      <li>Import the subscription link above (or scan the QR code) in <strong>Hiddify</strong> (supports all configs including Hysteria2/TUIC/AnyTLS), <strong>v2rayNG</strong>, <strong>Streisand</strong>, <strong>V2Box</strong>, or <strong>v2rayN</strong>.</li>
      <li>Tap <strong>Update Subscription</strong>, then run <strong>Real Delay / Test All Configs</strong> (and optionally Speed Test on the fastest 2–3).</li>
      <li>Results appear automatically on the administrator's dashboard — no screenshots needed!</li>
    </ol>
  </div>
</div>
</body>
</html>`,
		escIP, len(snap.Configs), working, remMin,
		savedBanner, html.EscapeString(basePrefix),
		html.EscapeString(basePrefix), escSub,
		html.EscapeString(v2rayNGDeep), html.EscapeString(hiddifyDeep), html.EscapeString(streisandDeep),
		html.EscapeString(basePrefix), fragCard)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, b.String())
}

const decoyWebsiteHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CloudMetric — Edge Telemetry &amp; Status</title>
<style>
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f8fafc;color:#0f172a;line-height:1.6}
header{background:#0f172a;color:#fff;padding:24px 20px}.in{max-width:840px;margin:0 auto}
main{padding:28px 20px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px;margin-top:18px}
.box{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px}.ok{color:#059669;font-weight:700}
footer{padding:24px 20px;color:#64748b;font-size:.85rem;border-top:1px solid #e2e8f0;margin-top:32px}
</style>
</head>
<body>
<header><div class="in"><h1 style="margin:0;font-size:1.4rem">CloudMetric Edge Status</h1><p style="margin:4px 0 0;opacity:.8">Global HTTP/TLS availability &amp; latency telemetry</p></div></header>
<main><div class="in">
  <p class="ok">&#9679; All regional edge collectors operational</p>
  <div class="grid">
    <div class="box"><strong>EU-Central Edge</strong><p>99.98% uptime · TLS 1.3 active</p></div>
    <div class="box"><strong>US-East Collector</strong><p>99.99% uptime · HTTP/2 active</p></div>
    <div class="box"><strong>AP-South Telemetry</strong><p>99.97% uptime · Nominal</p></div>
  </div>
</div></main>
<footer><div class="in">&copy; CloudMetric Telemetry Systems</div></footer>
</body>
</html>`

// ---------------------------------------------------------------------------
// Lightweight TLS ClientHello SNI Multiplexer (Zero Double-TLS)
// ---------------------------------------------------------------------------

type labPrefixConn struct {
	net.Conn
	buf []byte
}

func (c *labPrefixConn) Read(p []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func serveLabSNIMux(ctx context.Context, ln net.Listener, routes map[string]*labSNITarget, fallback *labSNITarget, onPeer func(localPort int, peerIP string)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go handleLabSNIConn(ctx, conn, routes, fallback, onPeer)
	}
}

func handleLabSNIConn(ctx context.Context, conn net.Conn, routes map[string]*labSNITarget, fallback *labSNITarget, onPeer func(localPort int, peerIP string)) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
	sni, peeked, err := peekLabClientHelloSNI(conn)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil && len(peeked) == 0 {
		return
	}
	target := routes[strings.ToLower(strings.TrimSuffix(sni, "."))]
	if target == nil {
		target = fallback
	}
	if target == nil || target.addr == "" {
		return
	}
	for _, h := range target.hits {
		h.handshakes.Add(1)
	}

	d := &net.Dialer{Timeout: 5 * time.Second}
	up, err := d.DialContext(ctx, "tcp", target.addr)
	if err != nil {
		return
	}
	defer up.Close()

	// Record local loopback ephemeral port -> real peer IP so XHTTP & gRPC
	// access.log lines (which cannot use TCP PROXY protocol headers) still
	// show the tester's true ISP IP in the live scorecard.
	if onPeer != nil {
		if la, ok := up.LocalAddr().(*net.TCPAddr); ok && la != nil {
			if host, _, herr := net.SplitHostPort(conn.RemoteAddr().String()); herr == nil && host != "" {
				onPeer(la.Port, host)
			}
		}
	}

	// Send PROXY protocol v1 header for inbounds configured with acceptProxyProtocol.
	if target.proxyProto {
		hdr := proxyproto.Header(proxyproto.V1, proxyproto.AddrsOf(conn))
		if _, werr := up.Write(hdr); werr != nil {
			return
		}
	}

	client := &labPrefixConn{Conn: conn, buf: peeked}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, client)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, up)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// ---------------------------------------------------------------------------
// Optional PROXY Protocol v1 Listener for Local Decoy & Guest HTTP Server
// ---------------------------------------------------------------------------

type labProxyProtoConn struct {
	net.Conn
	br         *bufio.Reader
	remoteAddr net.Addr
}

func (c *labProxyProtoConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

func (c *labProxyProtoConn) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return c.Conn.RemoteAddr()
}

// labProxyProtoListener parses an optional PROXY protocol v1 header line before
// net/http inspects RemoteAddr(), while passing non-PROXY connections straight
// through untouched.
type labProxyProtoListener struct {
	net.Listener
	ready   chan net.Conn
	done    chan struct{}
	closeMu sync.Mutex
	closed  bool
}

func newLabProxyProtoListener(inner net.Listener) *labProxyProtoListener {
	l := &labProxyProtoListener{
		Listener: inner,
		ready:    make(chan net.Conn, 64),
		done:     make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (l *labProxyProtoListener) closeDone() {
	l.closeMu.Lock()
	if !l.closed {
		l.closed = true
		close(l.done)
	}
	l.closeMu.Unlock()
}

func (l *labProxyProtoListener) acceptLoop() {
	defer l.closeDone()
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			wrapped := wrapLabProxyProtoConn(c)
			select {
			case l.ready <- wrapped:
			case <-l.done:
				_ = wrapped.Close()
			}
		}(raw)
	}
}

func (l *labProxyProtoListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *labProxyProtoListener) Close() error {
	l.closeDone()
	err := l.Listener.Close()
	for {
		select {
		case c := <-l.ready:
			_ = c.Close()
		default:
			return err
		}
	}
}

func wrapLabProxyProtoConn(raw net.Conn) net.Conn {
	br := bufio.NewReader(raw)
	_ = raw.SetReadDeadline(time.Now().Add(3 * time.Second))
	peek, err := br.Peek(6)
	var override net.Addr
	if err == nil && string(peek) == "PROXY " {
		line, lerr := br.ReadSlice('\n')
		if lerr == nil && len(line) <= 108 {
			fields := strings.Fields(strings.TrimRight(string(line), "\r\n"))
			if len(fields) >= 6 && (fields[1] == "TCP4" || fields[1] == "TCP6") {
				ip := net.ParseIP(fields[2])
				port, perr := strconv.Atoi(fields[4])
				if ip != nil && perr == nil && port >= 0 && port <= 65535 {
					override = &net.TCPAddr{IP: ip, Port: port}
				}
			}
		}
	}
	_ = raw.SetReadDeadline(time.Time{})
	return &labProxyProtoConn{Conn: raw, br: br, remoteAddr: override}
}

// peekLabClientHelloSNI reads a single TLS record header + payload and parses
// the SNI extension (type 0x0000) without modifying the byte stream.
func peekLabClientHelloSNI(r io.Reader) (string, []byte, error) {
	hdr := make([]byte, 5)
	n, err := io.ReadFull(r, hdr)
	if n == 0 {
		return "", nil, err
	}
	if err != nil {
		return "", hdr[:n], err
	}
	// TLS Handshake record = 0x16
	if hdr[0] != 0x16 {
		return "", hdr, nil
	}
	recLen := int(hdr[3])<<8 | int(hdr[4])
	if recLen <= 0 || recLen > 16384 {
		return "", hdr, nil
	}
	body := make([]byte, recLen)
	m, rerr := io.ReadFull(r, body)
	full := append(hdr, body[:m]...)
	if rerr != nil {
		return "", full, rerr
	}
	return parseLabSNI(body), full, nil
}

func parseLabSNI(rec []byte) string {
	// Handshake type 0x01 (ClientHello) + 3-byte len + 2-byte version + 32-byte random = 38 bytes
	if len(rec) < 39 || rec[0] != 0x01 {
		return ""
	}
	pos := 38
	// Session ID
	if pos >= len(rec) {
		return ""
	}
	sidLen := int(rec[pos])
	pos += 1 + sidLen
	// Cipher suites
	if pos+2 > len(rec) {
		return ""
	}
	csLen := int(rec[pos])<<8 | int(rec[pos+1])
	pos += 2 + csLen
	// Compression methods
	if pos >= len(rec) {
		return ""
	}
	cmLen := int(rec[pos])
	pos += 1 + cmLen
	// Extensions length
	if pos+2 > len(rec) {
		return ""
	}
	extTotal := int(rec[pos])<<8 | int(rec[pos+1])
	pos += 2
	end := pos + extTotal
	if end > len(rec) {
		end = len(rec)
	}
	for pos+4 <= end {
		extType := int(rec[pos])<<8 | int(rec[pos+1])
		extLen := int(rec[pos+2])<<8 | int(rec[pos+3])
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			// Server Name List: 2-byte list len, 1-byte name type (0 = host_name), 2-byte name len
			nameType := rec[pos+2]
			nameLen := int(rec[pos+3])<<8 | int(rec[pos+4])
			if nameType == 0 && 5+nameLen <= extLen {
				return string(rec[pos+5 : pos+5+nameLen])
			}
		}
		pos += extLen
	}
	return ""
}
