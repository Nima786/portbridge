package agent

// Isolated temporary sing-box runtime for Direct Config Lab Tier-2 protocols
// (Hysteria2, Hysteria2 + Salamander + UDP Port-Hopping, TUIC v5, and AnyTLS).
//
// Runs strictly inside the ephemeral session directory, shares the lab's
// ephemeral SSL certificate, parses singbox.log for per-config hit counts &
// real client IPs, and tears down all NAT port-hopping rules + files on stop.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"time"
)

const (
	singBoxCachedPath      = "/var/lib/portbridge/bin/sing-box"
	singBoxFallbackVersion = "1.14.7"
)

var (
	labSingBoxStart  = defaultLabSingBoxStart
	labSingBoxEnsure = defaultEnsureSingBoxBinary
	labSingBoxMocked bool
)

// SetLabSingBoxStartForTest swaps the isolated sing-box launcher during tests
// and returns a restore function.
func SetLabSingBoxStartForTest(fn func(ctx context.Context, sbBin, cfgPath string) (*exec.Cmd, error)) func() {
	directLabMu.Lock()
	prevStart := labSingBoxStart
	prevEnsure := labSingBoxEnsure
	prevMock := labSingBoxMocked
	if fn != nil {
		labSingBoxStart = fn
		labSingBoxEnsure = func(_ context.Context, _ string) (string, string, error) {
			return "sing-box", singBoxFallbackVersion, nil
		}
		labSingBoxMocked = true
	} else {
		labSingBoxStart = defaultLabSingBoxStart
		labSingBoxEnsure = defaultEnsureSingBoxBinary
		labSingBoxMocked = false
	}
	directLabMu.Unlock()
	return func() {
		directLabMu.Lock()
		labSingBoxStart = prevStart
		labSingBoxEnsure = prevEnsure
		labSingBoxMocked = prevMock
		directLabMu.Unlock()
	}
}

var singBoxVerRe = regexp.MustCompile(`sing-box\s+version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)

// FindSingBoxBinary locates an installed or cached sing-box binary.
func FindSingBoxBinary() (string, string) {
	candidates := []string{
		singBoxCachedPath,
		"/usr/local/bin/sing-box",
		"/usr/bin/sing-box",
	}
	if p, err := exec.LookPath("sing-box"); err == nil && p != "" {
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
		if ver := readSingBoxVersion(c); ver != "" {
			return c, ver
		}
	}
	return "", ""
}

func readSingBoxVersion(bin string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	if m := singBoxVerRe.FindStringSubmatch(string(out)); len(m) == 2 {
		return m[1]
	}
	first := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	if len(first) > 48 {
		first = first[:48]
	}
	return first
}

// singBoxSupportsAnyTLS reports whether the detected sing-box version supports
// the native AnyTLS inbound (introduced in sing-box v1.12.0).
func singBoxSupportsAnyTLS(ver string) bool {
	if ver == "" {
		return true
	}
	parts := strings.Split(strings.TrimPrefix(ver, "v"), ".")
	if len(parts) < 2 {
		return true
	}
	maj, _ := strconv.Atoi(parts[0])
	min, _ := strconv.Atoi(parts[1])
	return maj > 1 || (maj == 1 && min >= 12)
}

func defaultEnsureSingBoxBinary(ctx context.Context, confDir string) (string, string, error) {
	if bin, ver := FindSingBoxBinary(); bin != "" {
		return bin, ver, nil
	}
	if _, isReal := hostFor(confDir).(systemHost); !isReal || runtime.GOOS != "linux" {
		return "", "", errors.New("sing-box binary not found")
	}
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return "", "", fmt.Errorf("automatic sing-box download is only supported on linux amd64/arm64 (got %s)", arch)
	}

	ver := latestSingBoxVersion(ctx)
	if ver == "" {
		ver = singBoxFallbackVersion
	}
	dlURL := fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/sing-box-%s-linux-%s.tar.gz", ver, ver, arch)

	dctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(dctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "portbridge-directlab")
	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("downloading sing-box v%s: %w", ver, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("downloading sing-box v%s returned HTTP %d", ver, resp.StatusCode)
	}

	if err := os.MkdirAll(filepath.Dir(singBoxCachedPath), 0o755); err != nil {
		return "", "", err
	}
	tmpPath := singBoxCachedPath + ".tmp." + labRandHex(4)
	defer os.Remove(tmpPath)

	if err := extractSingBoxFromTarGz(io.LimitReader(resp.Body, 80<<20), tmpPath); err != nil {
		return "", "", fmt.Errorf("extracting sing-box archive: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return "", "", err
	}
	if err := os.Rename(tmpPath, singBoxCachedPath); err != nil {
		return "", "", err
	}
	gotVer := readSingBoxVersion(singBoxCachedPath)
	if gotVer == "" {
		_ = os.Remove(singBoxCachedPath)
		return "", "", errors.New("downloaded sing-box binary failed version check")
	}
	return singBoxCachedPath, gotVer, nil
}

func latestSingBoxVersion(ctx context.Context) string {
	qctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, "https://api.github.com/repos/SagerNet/sing-box/releases/latest", nil)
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

func extractSingBoxFromTarGz(r io.Reader, destPath string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if filepath.Base(hdr.Name) != "sing-box" {
			continue
		}
		f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		_, cerr := io.Copy(f, io.LimitReader(tr, 120<<20))
		serr := f.Close()
		if cerr != nil {
			return cerr
		}
		return serr
	}
	return errors.New("sing-box binary not found inside tar.gz archive")
}

func defaultLabSingBoxStart(ctx context.Context, sbBin, cfgPath string) (*exec.Cmd, error) {
	tctx, tcancel := context.WithTimeout(ctx, 10*time.Second)
	defer tcancel()
	if out, err := exec.CommandContext(tctx, sbBin, "check", "-c", cfgPath).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("sing-box config check failed: %s", strings.TrimSpace(string(out)))
	}
	cmd := exec.CommandContext(ctx, sbBin, "run", "-c", cfgPath)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting isolated sing-box: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" && err != nil {
			msg = err.Error()
		}
		return nil, fmt.Errorf("isolated sing-box exited immediately: %s", msg)
	case <-time.After(450 * time.Millisecond):
		return cmd, nil
	}
}

type labPortHopRange struct {
	Start  int
	End    int
	Target int
}

// buildLabSingBoxConfig constructs the isolated sing-box JSON and test config
// items for Hysteria2, Hysteria2 + Salamander + UDP Port-Hopping, TUIC v5, and
// AnyTLS (on sing-box >= 1.12).
func buildLabSingBoxConfig(
	sbVer string,
	logPath, certFile, keyFile string,
	sni, connectHost string,
	insecure bool,
	usedPorts map[int]bool,
	addCfg func(DirectLabConfigItem) *labConfigRuntime,
) (cfgJSON []byte, tcpPorts []int, udpPorts []int, hopRange *labPortHopRange, err error) {
	hy2Port, err := allocPublicUDPPort(usedPorts, 24600)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("allocating Hysteria2 UDP port: %w", err)
	}
	hy2HopPort, err := allocPublicUDPPort(usedPorts, 24610)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("allocating Hysteria2 Port-Hop UDP port: %w", err)
	}
	tuicPort, err := allocPublicUDPPort(usedPorts, 24620)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("allocating TUIC UDP port: %w", err)
	}
	udpPorts = append(udpPorts, hy2Port, hy2HopPort, tuicPort)

	// UDP port-hopping range redirected by temporary iptables PREROUTING NAT rule.
	hopStart, hopEnd := 31000, 31099
	hopRange = &labPortHopRange{Start: hopStart, End: hopEnd, Target: hy2HopPort}

	hy2Insecure := ""
	tuicInsecure := ""
	anyInsecure := ""
	if insecure {
		hy2Insecure = "&insecure=1"
		tuicInsecure = "&allow_insecure=1"
		anyInsecure = "&insecure=1"
	}

	tlsBlock := func(alpn []string) map[string]any {
		t := map[string]any{
			"enabled":          true,
			"server_name":      sni,
			"certificate_path": certFile,
			"key_path":         keyFile,
		}
		if len(alpn) > 0 {
			t["alpn"] = alpn
		}
		return t
	}

	var inbounds []map[string]any

	// 31. Hysteria2 (QUIC / HTTP/3)
	hy2Pass := "pbhy2_" + labRandHex(8)
	hy2Name := fmt.Sprintf("31-Hysteria2-QUIC-%d", hy2Port)
	cHy2 := addCfg(DirectLabConfigItem{
		ID:        "c31-hy2-std",
		Name:      hy2Name,
		Category:  "nextgen",
		Protocol:  "hysteria2",
		Transport: "quic-udp",
		Security:  "tls",
		Port:      hy2Port,
		SNI:       sni,
		Recipe:    fmt.Sprintf("Standalone sing-box / Hysteria2 (Non-3X-UI): QUIC UDP · Port %d · SNI %s · Masquerade https://www.samsung.com", hy2Port, sni),
		URI: fmt.Sprintf("hy2://%s@%s:%d?sni=%s&alpn=h3%s#%s",
			url.QueryEscape(hy2Pass), connectHost, hy2Port, url.QueryEscape(sni), hy2Insecure, url.QueryEscape(hy2Name)),
	})
	inbounds = append(inbounds, map[string]any{
		"type":        "hysteria2",
		"tag":         cHy2.item.ID,
		"listen":      "::",
		"listen_port": hy2Port,
		"up_mbps":     200,
		"down_mbps":   200,
		"masquerade":  "https://www.samsung.com",
		"users":       []map[string]any{{"name": cHy2.item.ID, "password": hy2Pass}},
		"tls":         tlsBlock([]string{"h3"}),
	})

	// 32. Hysteria2 + Salamander Obfuscation + UDP Port-Hopping (31000-31099 -> hy2HopPort)
	hy2HopPass := "pbhy2h_" + labRandHex(8)
	salPass := "pbsal_" + labRandHex(8)
	hy2HopName := fmt.Sprintf("32-Hysteria2-Salamander-PortHop-%d", hy2HopPort)
	cHy2Hop := addCfg(DirectLabConfigItem{
		ID:        "c32-hy2-salamander-hop",
		Name:      hy2HopName,
		Category:  "nextgen",
		Protocol:  "hysteria2",
		Transport: "quic-salamander-hop",
		Security:  "tls",
		Port:      hy2HopPort,
		SNI:       sni,
		Recipe:    fmt.Sprintf("Standalone sing-box / Hysteria2 (Non-3X-UI): Salamander Obfs + UDP Port-Hop %d-%d -> %d · SNI %s", hopStart, hopEnd, hy2HopPort, sni),
		URI: fmt.Sprintf("hy2://%s@%s:%d?obfs=salamander&obfs-password=%s&mport=%d-%d&sni=%s&alpn=h3%s#%s",
			url.QueryEscape(hy2HopPass), connectHost, hy2HopPort, url.QueryEscape(salPass), hopStart, hopEnd, url.QueryEscape(sni), hy2Insecure, url.QueryEscape(hy2HopName)),
	})
	inbounds = append(inbounds, map[string]any{
		"type":        "hysteria2",
		"tag":         cHy2Hop.item.ID,
		"listen":      "::",
		"listen_port": hy2HopPort,
		"up_mbps":     200,
		"down_mbps":   200,
		"obfs":        map[string]any{"type": "salamander", "password": salPass},
		"users":       []map[string]any{{"name": cHy2Hop.item.ID, "password": hy2HopPass}},
		"tls":         tlsBlock([]string{"h3"}),
	})

	// 33. TUIC v5 (QUIC 0-RTT UDP, BBR)
	tuicUUID := labNewUUID()
	tuicPass := "pbtuic_" + labRandHex(8)
	tuicName := fmt.Sprintf("33-TUIC-v5-QUIC-%d", tuicPort)
	cTUIC := addCfg(DirectLabConfigItem{
		ID:        "c33-tuic-v5",
		Name:      tuicName,
		Category:  "nextgen",
		Protocol:  "tuic",
		Transport: "quic-udp",
		Security:  "tls",
		Port:      tuicPort,
		SNI:       sni,
		Recipe:    fmt.Sprintf("Standalone sing-box / TUIC v5 (Non-3X-UI): QUIC UDP · BBR · Port %d · SNI %s", tuicPort, sni),
		URI: fmt.Sprintf("tuic://%s:%s@%s:%d?congestion_control=bbr&alpn=h3&sni=%s&udp_relay_mode=native%s#%s",
			tuicUUID, url.QueryEscape(tuicPass), connectHost, tuicPort, url.QueryEscape(sni), tuicInsecure, url.QueryEscape(tuicName)),
	})
	inbounds = append(inbounds, map[string]any{
		"type":               "tuic",
		"tag":                cTUIC.item.ID,
		"listen":             "::",
		"listen_port":        tuicPort,
		"congestion_control": "bbr",
		"users":              []map[string]any{{"name": cTUIC.item.ID, "uuid": tuicUUID, "password": tuicPass}},
		"tls":                tlsBlock([]string{"h3"}),
	})

	// 34. AnyTLS (TCP TLS-in-TLS padding stealth — sing-box v1.12+)
	if singBoxSupportsAnyTLS(sbVer) {
		anyPort, anyLn, aerr := allocPublicPort(nil, usedPorts, 24630)
		if aerr != nil {
			return nil, nil, nil, nil, fmt.Errorf("allocating AnyTLS TCP port: %w", aerr)
		}
		_ = anyLn.Close()
		tcpPorts = append(tcpPorts, anyPort)

		anyPass := "pbany_" + labRandHex(8)
		anyName := fmt.Sprintf("34-AnyTLS-Stealth-%d", anyPort)
		cAny := addCfg(DirectLabConfigItem{
			ID:        "c34-anytls",
			Name:      anyName,
			Category:  "nextgen",
			Protocol:  "anytls",
			Transport: "tcp-padding",
			Security:  "tls",
			Port:      anyPort,
			SNI:       sni,
			Recipe:    fmt.Sprintf("Standalone sing-box / AnyTLS (Non-3X-UI): TCP TLS Padding · Port %d · SNI %s", anyPort, sni),
			URI: fmt.Sprintf("anytls://%s@%s:%d?sni=%s%s#%s",
				url.QueryEscape(anyPass), connectHost, anyPort, url.QueryEscape(sni), anyInsecure, url.QueryEscape(anyName)),
		})
		inbounds = append(inbounds, map[string]any{
			"type":        "anytls",
			"tag":         cAny.item.ID,
			"listen":      "::",
			"listen_port": anyPort,
			"users":       []map[string]any{{"name": cAny.item.ID, "password": anyPass}},
			"tls":         tlsBlock(nil),
		})
	}

	sbCfg := map[string]any{
		"log": map[string]any{
			"level":     "info",
			"output":    logPath,
			"timestamp": true,
		},
		"inbounds": inbounds,
		"outbounds": []map[string]any{
			{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"rules": []map[string]any{
				{"action": "sniff"},
				{"ip_is_private": true, "action": "reject"},
				{"protocol": "bittorrent", "action": "reject"},
			},
			"final": "direct",
		},
	}

	raw, err := json.MarshalIndent(sbCfg, "", "  ")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return raw, tcpPorts, udpPorts, hopRange, nil
}

// labFirewallOpenPortHop adds temporary tagged UDP port-hopping rules:
// accepts UDP <start>:<end> in filter/INPUT and redirects to <target> in nat/PREROUTING.
func labFirewallOpenPortHop(confDir, sessionID string, hop *labPortHopRange) {
	if _, isReal := hostFor(confDir).(systemHost); !isReal || hop == nil || hop.Start <= 0 || hop.End < hop.Start {
		return
	}
	tag := "portbridge-lab:" + sessionID
	rng := fmt.Sprintf("%d:%d", hop.Start, hop.End)
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		_, _ = hostRun(bin, "-w", "5", "-I", "INPUT", "1", "-p", "udp", "--dport", rng,
			"-m", "comment", "--comment", tag, "-j", "ACCEPT")
		_, _ = hostRun(bin, "-w", "5", "-t", "nat", "-I", "PREROUTING", "1", "-p", "udp", "--dport", rng,
			"-m", "comment", "--comment", tag, "-j", "REDIRECT", "--to-ports", strconv.Itoa(hop.Target))
	}
}

var (
	sbConnFromRe = regexp.MustCompile(`\[(\d+)\s+[^\]]+\]\s+inbound/[^[]+\[([^\]]+)\]:\s+inbound (?:packet )?connection from\s+(\[[^\]]+\]|[^:\s]+):[0-9]+`)
	sbConnUserRe = regexp.MustCompile(`\[(\d+)\s+[^\]]+\]\s+inbound/[^[]+\[([^\]]+)\]:\s+\[([A-Za-z0-9._-]+)\]\s+inbound (?:packet )?connection to\s+`)
	sbTimeRe     = regexp.MustCompile(`(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})`)
)

// parseSingBoxLog reads sing-box's log file and merges authenticated per-config
// traffic hits and client IPs into the shared lab scorecard map.
func parseSingBoxLog(logPath string, out map[string]labLogStat) {
	if logPath == "" {
		return
	}
	f, err := os.Open(logPath)
	if err != nil {
		return
	}
	defer f.Close()

	connIP := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	for sc.Scan() {
		line := sc.Text()
		if m := sbConnFromRe.FindStringSubmatch(line); len(m) == 4 {
			ip := strings.Trim(m[3], "[]")
			if ip != "" {
				connIP[m[1]] = ip
			}
			continue
		}
		if m := sbConnUserRe.FindStringSubmatch(line); len(m) == 4 {
			connID := m[1]
			userID := m[3]
			cur := out[userID]
			cur.hits++
			if ip := connIP[connID]; ip != "" && !slices.Contains(cur.ips, ip) && len(cur.ips) < 32 {
				cur.ips = append(cur.ips, ip)
			}
			if tm := sbTimeRe.FindStringSubmatch(line); len(tm) == 2 {
				cur.lastHit = tm[1]
			}
			out[userID] = cur
		}
	}
}

// buildLabFragmentProfileJSON constructs a complete standalone Xray client JSON
// profile (compatible with v2rayNG, v2rayN, Hiddify, and Streisand JSON-array
// subscriptions) that routes the target VLESS inbound through a freedom
// TLS-ClientHello fragment outbound ("tlshello", 10-20 bytes, 10-20ms).
func buildLabFragmentProfileJSON(remarks, addr string, port int, uuid, transport, sni, path string, insecure bool) map[string]any {
	tlsCfg := map[string]any{
		"serverName":  sni,
		"fingerprint": "chrome",
	}
	if insecure {
		tlsCfg["allowInsecure"] = true
	}
	ss := map[string]any{
		"network":     transport,
		"security":    "tls",
		"tlsSettings": tlsCfg,
		"sockopt": map[string]any{
			"dialerProxy": "fragment-out",
		},
	}
	switch transport {
	case "ws":
		tlsCfg["alpn"] = []string{"http/1.1"}
		ss["wsSettings"] = map[string]any{
			"path": path,
			"host": sni,
		}
	case "xhttp":
		tlsCfg["alpn"] = []string{"h2", "http/1.1"}
		ss["xhttpSettings"] = map[string]any{
			"path": path,
			"host": sni,
			"mode": "auto",
		}
	}
	return map[string]any{
		"remarks": remarks,
		"log":     map[string]any{"loglevel": "warning"},
		"inbounds": []map[string]any{
			{
				"tag":      "socks",
				"port":     10808,
				"listen":   "127.0.0.1",
				"protocol": "socks",
				"settings": map[string]any{"auth": "noauth", "udp": true},
				"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls"}},
			},
		},
		"outbounds": []map[string]any{
			{
				"tag":      "proxy",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []map[string]any{
						{
							"address": addr,
							"port":    port,
							"users": []map[string]any{
								{"id": uuid, "encryption": "none"},
							},
						},
					},
				},
				"streamSettings": ss,
			},
			{
				"tag":      "fragment-out",
				"protocol": "freedom",
				"settings": map[string]any{
					"fragment": map[string]any{
						"packets":  "tlshello",
						"length":   "10-20",
						"interval": "10-20",
					},
				},
				"streamSettings": map[string]any{
					"sockopt": map[string]any{"tcpNoDelay": true},
				},
			},
			{"tag": "direct", "protocol": "freedom", "settings": map[string]any{}},
			{"tag": "block", "protocol": "blackhole", "settings": map[string]any{}},
		},
	}
}

func labCleanHostAddr(addr string) string {
	return strings.Trim(strings.TrimSpace(addr), "[]")
}

// buildXHTTPDualPathURI emits a standard VLESS XHTTP share URI with mode=stream-up
// and an extra.downloadSettings JSON payload so upload and download traverse two
// distinct paths (e.g. CF CDN upload -> Direct Real TLS or Reality download).
func buildXHTTPDualPathURI(uuid, upHost string, upPort int, upSecurity, upSNI, upPath, upPubKey, upSID string, upInsecure bool, downSettings map[string]any, name string) string {
	extraBytes, _ := json.Marshal(map[string]any{
		"downloadSettings": downSettings,
	})
	q := url.Values{}
	q.Set("type", "xhttp")
	q.Set("security", upSecurity)
	q.Set("sni", upSNI)
	q.Set("path", upPath)
	q.Set("mode", "stream-up")
	q.Set("fp", "chrome")
	if upSecurity == "reality" {
		q.Set("pbk", upPubKey)
		q.Set("sid", upSID)
	} else {
		q.Set("host", upSNI)
		if upInsecure {
			q.Set("allowInsecure", "1")
		}
	}
	q.Set("extra", string(extraBytes))
	hostDisp := upHost
	if ip := net.ParseIP(hostDisp); ip != nil && ip.To4() == nil {
		hostDisp = "[" + hostDisp + "]"
	}
	return fmt.Sprintf("vless://%s@%s:%d?%s#%s", uuid, hostDisp, upPort, q.Encode(), url.QueryEscape(name))
}
