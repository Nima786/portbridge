package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Nima786/portbridge/internal/engine"
)

// PairingData represents the decoded attributes from a PortBridge join code.
type PairingData struct {
	Version     string
	Name        string
	Mode        string
	TunnelPort  string
	RelayIP     string
	ServerIP    string
	InboundPort string
	Pool        string
	Transport   string
	ServerName  string
	WSPath      string
	CDN         string
	AltHost     string
	Mux         string
	MuxLinks    string
	Secret      string

	// Added in version 6: the stealth settings of the dialling side. Without
	// them a code made for a CDN tunnel produced a foreign side that forgot the
	// browser hello, the split hello and the clean addresses.
	UTLS        string
	TLSFragment string
	ECH         string
	CleanIPs    string

	// Added in version 7, and only sent when used: a plain link that opens with a
	// web header, and the name that header claims. See httpheader.go.
	HTTPHeader string
	HTTPHost   string

	// Added in version 8, and only sent when used: the tunnel runs over a private
	// GRE link between the two servers. Both ends work out the link's addresses
	// from the two public addresses in the code; see gre.go.
	GRE string

	// Added in version 9, and only sent when used: passes strangers to the real
	// website instead of presenting our own certificate.
	RealSite  string
	CoverSite string

	// Added in version 10, and only sent when used: the service is told each
	// user's real address (off, v1 or v2). See proxyproto.go.
	ProxyProtocol string

	// Whitelisted SNI decoy ClientHello and source IP spoofing settings.
	SNISpoof     string
	SpoofSNI     string
	IPSpoof      string
	SpoofIP      string
	SIT          string
	AntiFreeze   string
	PortHop      string
	PortHopPorts string
	TwinPath     string
	Asymmetric   string
	AsymUplink   string
	AsymDownlink string
	AsymDownPort string
	MaxConn      string
	ForwardProto string

	// Website Bridge & Smart Outbound Proxy settings.
	WebsiteBridge         string
	WebsiteDomains        string
	OutboundProxy         string
	OutboundProxyPort     string
	OutboundProxyMode     string
	OutboundIranDomains   string
	OutboundBypassDomains string
}

// pairingVersionMax is the newest code this build understands. The menu keeps
// the same number in PAIRING_VERSION_MAX, and a test holds the two together.
const pairingVersionMax = 10

// decodePairingCode parses a base64 encoded pairing code into structured data.
func decodePairingCode(code string) (*PairingData, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, errors.New("empty pairing code")
	}
	raw, err := base64.StdEncoding.DecodeString(code)
	if err != nil {
		return nil, fmt.Errorf("decoding base64: %w", err)
	}

	kv := make(map[string]string)
	lines := strings.Split(string(raw), "\n")
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		parts := strings.SplitN(l, "=", 2)
		if len(parts) == 2 {
			kv[parts[0]] = parts[1]
		}
	}

	p := &PairingData{
		Version:     kv["v"],
		Name:        kv["name"],
		Mode:        kv["mode"],
		TunnelPort:  kv["tunnel_port"],
		RelayIP:     kv["relay_ip"],
		ServerIP:    kv["server_ip"],
		InboundPort: kv["inbound_port"],
		Pool:        kv["pool"],
		Transport:   kv["transport"],
		ServerName:  kv["server_name"],
		WSPath:      kv["ws_path"],
		CDN:         kv["cdn"],
		AltHost:     kv["alt_host"],
		Mux:         kv["mux"],
		MuxLinks:    kv["mux_links"],
		Secret:      kv["secret"],
		UTLS:        kv["utls"],
		TLSFragment: kv["tls_fragment"],
		ECH:         kv["ech"],
		CleanIPs:    kv["clean_ips"],
		GRE:         kv["gre"],
		HTTPHeader:  kv["http_header"],
		HTTPHost:    kv["http_host"],
		RealSite:    kv["real_site"],
		CoverSite:   kv["cover_site"],

		ProxyProtocol: kv["proxy_protocol"],
		SNISpoof:      kv["sni_spoof"],
		SpoofSNI:      kv["spoof_sni"],
		IPSpoof:       kv["ip_spoof"],
		SpoofIP:       kv["spoof_ip"],
		SIT:           kv["sit"],
		AntiFreeze:    kv["anti_freeze"],
		PortHop:       kv["port_hop"],
		PortHopPorts:  kv["port_hop_ports"],
		TwinPath:      kv["twin_path"],
		Asymmetric:    kv["asymmetric"],
		AsymUplink:    kv["asym_uplink"],
		AsymDownlink:  kv["asym_downlink"],
		AsymDownPort:  kv["asym_down_port"],
		MaxConn:       kv["max_conn"],
		ForwardProto:  kv["forward_proto"],

		WebsiteBridge:         kv["website_bridge"],
		WebsiteDomains:        kv["website_domains"],
		OutboundProxy:         kv["outbound_proxy"],
		OutboundProxyPort:     kv["outbound_proxy_port"],
		OutboundProxyMode:     kv["outbound_proxy_mode"],
		OutboundIranDomains:   kv["outbound_iran_domains"],
		OutboundBypassDomains: kv["outbound_bypass_domains"],
	}

	if v, err := strconv.Atoi(p.Version); err == nil && v > pairingVersionMax {
		return nil, fmt.Errorf("this pairing code was made by a newer PortBridge (code version %d, this one understands up to %d); update this server first", v, pairingVersionMax)
	}

	if p.Name == "" || p.Mode == "" || p.TunnelPort == "" || p.Secret == "" {
		return nil, errors.New("pairing code missing required fields")
	}
	if p.Transport == "" {
		p.Transport = "plain"
	}
	if p.Pool == "" {
		p.Pool = "25"
	}
	if p.Mux == "" {
		p.Mux = "off"
	}
	if p.MuxLinks == "" {
		p.MuxLinks = "4"
	}
	if p.CDN == "" {
		p.CDN = "off"
	}

	return p, nil
}

// applyPairingData configures and starts a tunnel on the local server.
//
// It is all or nothing. Every check that can be made before touching the machine
// is made first, and if anything fails after that, what was done is undone, so a
// refused code never leaves a half-made tunnel behind.
func applyPairingData(p *PairingData, confDir string) error {
	return applyPairingWarn(p, confDir, nil)
}

// applyPairingWarn is applyPairingData that also reports things worth knowing
// that did not stop the tunnel, such as a service that is not running yet.
func applyPairingWarn(p *PairingData, confDir string, warns *[]string) error {
	if confDir == "" {
		confDir = defaultTunnelsDir
	}
	if err := validatePairing(p); err != nil {
		return err
	}

	agentOpMu.Lock()
	defer agentOpMu.Unlock()

	host := hostFor(confDir)

	if err := os.MkdirAll(confDir, 0o700); err != nil {
		return fmt.Errorf("creating tunnels dir: %w", err)
	}

	confFile := filepath.Join(confDir, p.Name+".conf")
	secretFile := filepath.Join(confDir, p.Name+".secret")
	certFile := filepath.Join(confDir, p.Name+".crt")
	keyFile := filepath.Join(confDir, p.Name+".key")

	// Never replace a tunnel that is already here: that would swap its secret and
	// settings under a running service.
	for _, f := range []string{confFile, secretFile} {
		if _, err := os.Stat(f); err == nil {
			return fmt.Errorf("a tunnel named %q already exists on this server; delete it first or use another name", p.Name)
		}
	}

	// Both the port between the servers and the service ports are checked before
	// anything is written, and the reasons are given in full so they can be fixed.
	notes, err := checkPairingPorts(p, confDir, host, "")
	if err != nil {
		return err
	}
	if warns != nil {
		*warns = append(*warns, notes...)
	}

	confText := buildOriginConf(p, secretFile, certFile, keyFile)

	// From here on, failure undoes what was written. A certificate and key that
	// were already there (put in place by hand, say) are not ours to delete.
	_, certErr := os.Stat(certFile)
	_, keyErr := os.Stat(keyFile)
	certExisted, keyExisted := certErr == nil, keyErr == nil
	undo := func() {
		_ = os.Remove(confFile)
		_ = os.Remove(secretFile)
		if !certExisted {
			_ = os.Remove(certFile)
		}
		if !keyExisted {
			_ = os.Remove(keyFile)
		}
	}

	// The secret first, and never readable by anyone else.
	if err := writeFileAtomic(secretFile, []byte(p.Secret), 0o600); err != nil {
		undo()
		return fmt.Errorf("writing secret: %w", err)
	}
	if err := writeFileAtomic(confFile, []byte(confText), 0o600); err != nil {
		undo()
		return fmt.Errorf("writing config: %w", err)
	}

	// Everything the service itself will check at start, checked now: a tunnel
	// that passes here can start, and one that cannot is refused with the reason
	// instead of being enabled and left to fail in a loop.
	cfg, err := engine.LoadConfig(confFile)
	if err != nil {
		undo()
		return fmt.Errorf("validating config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		undo()
		return fmt.Errorf("validating config: %w", err)
	}
	if err := cfg.LoadSecret(); err != nil {
		undo()
		return fmt.Errorf("validating secret: %w", err)
	}

	// In direct mode with TLS/H3/Asymmetric, origin needs a certificate prepared.
	if (cfg.Transport != engine.TransportPlain && !engine.IsKCPFamily(cfg.Transport) && cfg.Mode == engine.ModeDirect) || cfg.Asymmetric {
		if _, err := engine.EnsureCert(certFile, keyFile, cfg.EffectiveServerName()); err != nil {
			undo()
			return fmt.Errorf("preparing the certificate: %w", err)
		}
	}

	if err := host.FirewallApply(p.Name); err != nil {
		if cfg.GRE || cfg.SIT {
			// The helper also makes the GRE/SIT link, and a tunnel that runs over
			// one cannot start without it. Say why instead of leaving a service
			// that fails to find its address.
			_ = host.FirewallRemove(p.Name)
			undo()
			_ = host.FirewallSweep()
			if cfg.SIT {
				return fmt.Errorf("this server could not make the private 6in4 (SIT) link: %w", err)
			}
			return fmt.Errorf("this server could not make the private GRE link: %w", err)
		}
		log.Printf("[%s] warning: %v", p.Name, err)
	}

	_ = host.Reload()
	if err := host.Enable(p.Name); err != nil {
		if errors.Is(err, errNoSystemd) {
			// The files are in place; only the starting is left to the owner.
			log.Printf("[%s] %v", p.Name, err)
			if notes := syncWebsiteBridgeOrigin(cfg, nil, confDir); len(notes) > 0 && warns != nil {
				*warns = append(*warns, notes...)
			}
			return nil
		}
		_ = host.Disable(p.Name)
		_ = host.FirewallRemove(p.Name)
		undo()
		_ = host.FirewallSweep()
		_ = host.Reload()
		return err
	}
	if err := confirmRunning(host, p.Name); err != nil {
		_ = host.Disable(p.Name)
		_ = host.FirewallRemove(p.Name)
		undo()
		_ = host.FirewallSweep()
		_ = host.Reload()
		return err
	}

	if notes := syncWebsiteBridgeOrigin(cfg, nil, confDir); len(notes) > 0 && warns != nil {
		*warns = append(*warns, notes...)
	}

	return nil
}

// writeFileAtomic writes to a temporary file and renames it into place, so a
// reader never sees half of it.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if err := os.Chmod(name, perm); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	// Flushed to disk before the rename: after a power cut the file is then
	// either the old one or the new one, never an empty one.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// deleteTunnel removes a tunnel config, secrets, firewall rules, and stops its service.
func deleteTunnel(name string, confDir string) error {
	if confDir == "" {
		confDir = defaultTunnelsDir
	}
	if err := validTunnelName(name); err != nil {
		return err
	}

	agentOpMu.Lock()
	defer agentOpMu.Unlock()

	host := hostFor(confDir)
	confFile := filepath.Join(confDir, name+".conf")
	secretFile := filepath.Join(confDir, name+".secret")
	certFile := filepath.Join(confDir, name+".crt")
	keyFile := filepath.Join(confDir, name+".key")
	oldCfg, _ := engine.LoadConfig(confFile)

	// Stopped before anything is removed, so the service is not left running on
	// settings that have gone.
	if err := host.Disable(name); err != nil {
		log.Printf("[%s] stopping the service: %v", name, err)
	}
	if err := host.FirewallRemove(name); err != nil {
		log.Printf("[%s] removing firewall rules: %v", name, err)
	}

	_ = os.Remove(confFile)
	_ = os.Remove(secretFile)
	_ = os.Remove(certFile)
	_ = os.Remove(keyFile)
	host.RemoveRuntime(name)
	_ = host.Reload()
	// With the settings gone, anything of this tunnel's left in the firewall (by
	// an older version, or a clean-up that stopped half way) is cleared too.
	if err := host.FirewallSweep(); err != nil {
		log.Printf("[%s] sweeping leftovers: %v", name, err)
	}
	cleanupWebsiteBridgeOrigin(name, oldCfg, confDir)
	return nil
}

// parseAgentConfigFile reads listen address and token from a simple key=val config.
func parseAgentConfigFile(path string) (listen string, token string, certFile string, keyFile string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", "", "", err
	}
	lines := strings.Split(string(data), "\n")
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		parts := strings.SplitN(l, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		switch k {
		case "listen":
			listen = v
		case "token":
			token = v
		case "cert_file":
			certFile = v
		case "key_file":
			keyFile = v
		}
	}
	return listen, token, certFile, keyFile, nil
}

// ensureAgentConfigFile reads or creates a default agent config with a secure token.
func ensureAgentConfigFile(path string) (listen string, token string, certFile string, keyFile string, err error) {
	if _, err := os.Stat(path); err == nil {
		return parseAgentConfigFile(path)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", "", "", fmt.Errorf("creating agent config directory: %w", err)
	}

	tokBytes := make([]byte, 24)
	if _, err := rand.Read(tokBytes); err != nil {
		return "", "", "", "", fmt.Errorf("generating agent token: %w", err)
	}
	genToken := "pba_" + hex.EncodeToString(tokBytes)
	defaultListen := "0.0.0.0:2083"

	content := fmt.Sprintf("# PortBridge Management Agent configuration\nlisten = %s\ntoken = %s\n", defaultListen, genToken)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return "", "", "", "", fmt.Errorf("writing agent config: %w", err)
	}
	log.Printf("[agent] generated new agent configuration at %s", path)
	return defaultListen, genToken, "", "", nil
}

// parseAgentClientConfigFile parses client config with url and token.
func parseAgentClientConfigFile(path string) (url string, token string, err error) {
	url, token, _, err = parseAgentClientProfile(path)
	return url, token, err
}

// parseAgentClientProfile is the same with the pinned certificate fingerprint,
// if the profile has one.
func parseAgentClientProfile(path string) (url string, token string, fingerprint string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", "", err
	}
	lines := strings.Split(string(data), "\n")
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		parts := strings.SplitN(l, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		switch k {
		case "url", "agent_url":
			url = v
		case "token", "agent_token":
			token = v
		case "fingerprint", "agent_fingerprint", "cert_fingerprint":
			fingerprint = v
		}
	}
	return url, token, fingerprint, nil
}

func checkAgentAuth(r *http.Request, token string) bool {
	if token == "" {
		return false
	}
	authHeader := r.Header.Get("Authorization")
	var got string
	if strings.HasPrefix(authHeader, "Bearer ") {
		got = strings.TrimPrefix(authHeader, "Bearer ")
	} else {
		got = r.Header.Get("X-PortBridge-Token")
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

// runAgentServer starts the HTTP/JSON management server.
func runAgentServer(listenAddr, token, certFile, keyFile, confDir string, allowUpdates func() bool) error {
	if token == "" {
		return errors.New("agent token cannot be empty")
	}
	if listenAddr == "" {
		listenAddr = "0.0.0.0:2083"
	}
	return serveAgent(listenAddr, certFile, keyFile, newAgentHandler(token, confDir, allowUpdates))
}

// NewHandler is everything an agent answers, for the panel: for its own server,
// which it serves in-process, and for its tests. allowUpdates says whether
// POST /api/update may install a release; nil means never.
func NewHandler(token, confDir string, allowUpdates func() bool) http.Handler {
	return newAgentHandler(token, confDir, allowUpdates)
}

// newAgentHandler is everything the agent answers. The same handler serves both
// requests that come in on the agent's own port and those the panel hands over
// while the agent is calling it (see callhome.go).
func newAgentHandler(token, confDir string, allowUpdates func() bool) *http.ServeMux {
	mux := http.NewServeMux()

	// POST /api/tunnel/create-edge: make and start the Iran half of a tunnel, as
	// the menu's "Create a tunnel" does, and give back the code for the other half.
	mux.HandleFunc("/api/tunnel/create-edge", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var spec EdgeSpec
		dec := json.NewDecoder(io.LimitReader(r.Body, 64*1024))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&spec); err != nil {
			writeJSONReply(w, http.StatusBadRequest, EdgeResult{Error: "the tunnel's settings could not be read: " + err.Error()})
			return
		}
		res, err := CreateEdge(spec, confDir)
		if err != nil {
			res.Error = err.Error()
			writeJSONReply(w, http.StatusUnprocessableEntity, res)
			return
		}
		writeJSONReply(w, http.StatusOK, res)
	})

	// POST /api/tunnel/service: start, stop or restart one tunnel.
	mux.HandleFunc("/api/tunnel/service", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Name   string `json:"name"`
			Action string `json:"action"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "name and action required"})
			return
		}
		if err := tunnelService(confDir, req.Name, req.Action); err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true})
	})

	// POST /api/tunnel/code: the pairing code of a tunnel made on this server,
	// to paste on its foreign server by hand.
	mux.HandleFunc("/api/tunnel/code", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "name required"})
			return
		}
		code, err := edgePairingCode(confDir, req.Name)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "code": code})
	})

	// POST /api/update and /api/release: updating PortBridge (see update.go).
	work := updateWorkDirFor(confDir)
	mux.HandleFunc("/api/update", updateHandler(token, allowUpdates, work))
	mux.HandleFunc("/api/update/part", updatePartHandler(token, allowUpdates, work))
	mux.HandleFunc("/api/release", releaseHandler(token))

	// POST /api/tunnel/join and /api/tunnel/update take the same pairing code. One
	// makes a tunnel that does not exist yet; the other changes the ports and
	// settings of one that does.
	codeHandler := func(update bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
				return
			}
			if !checkAgentAuth(r, token) {
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
			if err != nil {
				http.Error(w, `{"error":"reading body"}`, http.StatusBadRequest)
				return
			}
			var req struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(body, &req); err != nil || req.Code == "" {
				http.Error(w, `{"error":"code required in json body"}`, http.StatusBadRequest)
				return
			}
			p, err := decodePairingCode(req.Code)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
				return
			}
			var warns []string
			verb := "deployed and started"
			if update {
				err = updatePairingData(p, confDir, &warns)
				verb = "updated and restarted"
			} else {
				err = applyPairingWarn(p, confDir, &warns)
			}
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":       true,
				"name":     p.Name,
				"message":  fmt.Sprintf("tunnel %q %s successfully", p.Name, verb),
				"warnings": warns,
			})
		}
	}
	mux.HandleFunc("/api/tunnel/join", codeHandler(false))
	mux.HandleFunc("/api/tunnel/update", codeHandler(true))

	// POST /api/ports: which of a list of ports can this server give a tunnel?
	mux.HandleFunc("/api/ports", portsHandler(token, confDir))

	// GET /api/addresses: this server's public IPv4 and IPv6 addresses.
	mux.HandleFunc("/api/addresses", addressesHandler(token))

	// POST /api/tunnel/delete
	mux.HandleFunc("/api/tunnel/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}

		body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
		if err != nil {
			http.Error(w, `{"error":"reading body"}`, http.StatusBadRequest)
			return
		}

		var req struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(body, &req); err != nil || req.Name == "" {
			http.Error(w, `{"error":"name required in json body"}`, http.StatusBadRequest)
			return
		}

		if err := deleteTunnel(req.Name, confDir); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":      true,
			"name":    req.Name,
			"message": fmt.Sprintf("tunnel %q deleted successfully", req.Name),
		})
	})

	// GET /api/status
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}

		entries, _ := os.ReadDir(confDir)
		var tunnels []string
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".conf") {
				tunnels = append(tunnels, strings.TrimSuffix(e.Name(), ".conf"))
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":      true,
			"version": engine.Version,
			"tunnels": tunnels,
		})
	})

	// GET /api/overview: this server and every tunnel on it, for the panel.
	mux.HandleFunc("/api/overview", func(w http.ResponseWriter, r *http.Request) {
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(LocalOverview(confDir))
	})

	// POST /api/tunnel/edit-edge: change ports, proxy protocol, pool/mux links, or firewall.
	mux.HandleFunc("/api/tunnel/edit-edge", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var spec EditSpec
		dec := json.NewDecoder(io.LimitReader(r.Body, 64*1024))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&spec); err != nil {
			writeJSONReply(w, http.StatusBadRequest, EdgeResult{Error: "the tunnel's settings could not be read: " + err.Error()})
			return
		}
		res, err := EditEdge(spec, confDir)
		if err != nil {
			res.Error = err.Error()
			writeJSONReply(w, http.StatusUnprocessableEntity, res)
			return
		}
		writeJSONReply(w, http.StatusOK, res)
	})

	// POST /api/tunnel/logs: recent journalctl lines for one tunnel.
	mux.HandleFunc("/api/tunnel/logs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Name  string `json:"name"`
			Lines int    `json:"lines"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Name == "" {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "name required"})
			return
		}
		logs, err := tunnelLogs(confDir, req.Name, req.Lines)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "logs": logs})
	})

	// POST /api/tunnel/check: diagnostic checks for one tunnel half.
	mux.HandleFunc("/api/tunnel/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Name == "" {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "name required"})
			return
		}
		rep, err := CheckTunnel(confDir, req.Name)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, rep)
	})

	// POST /api/tunnel/clients: live connected/rate-limited client IP telemetry and abuse guard settings.
	mux.HandleFunc("/api/tunnel/clients", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Name == "" {
			writeJSONReply(w, http.StatusBadRequest, ClientInspectorReport{Error: "name required"})
			return
		}
		rep, err := ReadClientInspector(confDir, req.Name)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, ClientInspectorReport{Error: err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, rep)
	})

	// POST /api/tunnel/client-guard: update per-IP limits or block/unblock client IPs live.
	mux.HandleFunc("/api/tunnel/client-guard", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req ClientGuardUpdateRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil || req.Name == "" {
			writeJSONReply(w, http.StatusBadRequest, ClientInspectorReport{Error: "name required"})
			return
		}
		rep, err := UpdateClientGuard(confDir, req)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, ClientInspectorReport{Error: err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, rep)
	})

	// POST /api/tunnel/speedtest: run in-tunnel latency & throughput test.
	mux.HandleFunc("/api/tunnel/speedtest", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Name   string  `json:"name"`
			SizeMB float64 `json:"size_mb"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Name == "" {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "name required"})
			return
		}
		// The test can run past the usual two-minute limit on a slow link (the
		// longer timed transfers); without more time the answer would be lost.
		extendDeadlines(w, 3*time.Minute)
		out, err := tunnelSpeedtest(confDir, req.Name, req.SizeMB)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error(), "output": out})
			return
		}
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "output": out})
	})

	// POST /api/tunnel/test-outbound: verify the local smart outbound proxy on a Website Bridge.
	mux.HandleFunc("/api/tunnel/test-outbound", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Name       string `json:"name"`
			CustomHost string `json:"custom_host"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Name == "" {
			writeJSONReply(w, http.StatusBadRequest, OutboundTestResult{Error: "name required"})
			return
		}
		res, err := TestOutboundProxy(confDir, req.Name, req.CustomHost)
		if err != nil {
			res.Error = err.Error()
			writeJSONReply(w, http.StatusUnprocessableEntity, res)
			return
		}
		writeJSONReply(w, http.StatusOK, res)
	})

	// GET or POST /api/tune: inspect or toggle BBR speed tuning on this server.
	mux.HandleFunc("/api/tune", func(w http.ResponseWriter, r *http.Request) {
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet {
			writeJSONReply(w, http.StatusOK, readTuneStatus(confDir))
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Enable bool `json:"enable"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid request"})
			return
		}
		info, err := applyTune(confDir, req.Enable)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, info)
	})

	// GET or POST /api/firewall: inspect bridge-port firewall rules or sweep/bulk-update them.
	mux.HandleFunc("/api/firewall", func(w http.ResponseWriter, r *http.Request) {
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet {
			writeJSONReply(w, http.StatusOK, readFirewallStatus(confDir))
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Action       string `json:"action"` // "sweep", "on-all", "off-all", "abuse-on", "abuse-off"
			BlockTorrent *bool  `json:"block_torrent,omitempty"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Action == "" {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "action required"})
			return
		}
		info, err := applyFirewallAction(confDir, req.Action, req.BlockTorrent)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, info)
	})

	// POST /api/probe/listen: open an ephemeral multi-transport probe listener.
	mux.HandleFunc("/api/probe/listen", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			PreferredPort int   `json:"preferred_port"`
			AvoidPorts    []int `json:"avoid_ports"`
			HTTP1Only     bool  `json:"http1_only,omitempty"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
		// Never test on a port a tunnel here owns, running or stopped: the
		// benchmark recommends the port it tested on, and the new tunnel
		// could not have it. Ports something listens on (the panel, this
		// agent, a web server) cannot be taken by the listener anyway.
		avoid := map[int]bool{}
		for _, c := range portsClaimedByOthers(confDir, "") {
			avoid[c.port] = true
		}
		for _, p := range req.AvoidPorts {
			if p >= 1 && p <= 65535 {
				avoid[p] = true
			}
		}
		// The panel closes the listener when the run ends; this is only the
		// limit for a run abandoned half way. A slow pair with IPv6 and
		// re-tests can take well over five minutes.
		pl, err := engine.StartProbeListenerAvoiding("0.0.0.0", req.PreferredPort, avoid, nil, 20*time.Minute)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if req.HTTP1Only {
			pl.SetHTTP1Only(true)
		}
		id := registerProbeListener(pl)
		writeJSONReply(w, http.StatusOK, map[string]any{
			"ok":     true,
			"id":     id,
			"port":   pl.Port,
			"secret": base64.StdEncoding.EncodeToString(pl.Secret),
		})
	})

	// POST /api/probe/stop: close an ephemeral probe listener early.
	mux.HandleFunc("/api/probe/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
		stopProbeListener(req.ID)
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true})
	})

	// POST /api/probe/dial: benchmark a batch of transport candidates against a peer probe listener.
	mux.HandleFunc("/api/probe/dial", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Specs      []engine.ProbeCandidateSpec `json:"specs"`
			Secret     string                      `json:"secret"`
			BurstBytes int                         `json:"burst_bytes"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid probe request"})
			return
		}
		sec, err := base64.StdEncoding.DecodeString(req.Secret)
		if err != nil || len(sec) < 16 {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid probe secret"})
			return
		}
		// A batch (Auto-Heal tests every candidate in one request) runs far
		// past the usual two-minute limit, and the answer would be lost.
		extendDeadlines(w, 15*time.Minute)
		results := engine.RunProbeDialer(r.Context(), req.Specs, sec, req.BurstBytes)
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "results": results})
	})

	// POST /api/probe/sni-scan: scan candidate whitelisted SNIs from this server.
	mux.HandleFunc("/api/probe/sni-scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			TargetAddr string   `json:"target_addr"`
			Candidates []string `json:"candidates"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req)
		results := engine.ScanWhitelistedSNIs(r.Context(), req.TargetAddr, req.Candidates)
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "results": results})
	})

	// POST /api/probe/cf-scan: end-to-end Cloudflare Clean-IP scan from this Relay server.
	mux.HandleFunc("/api/probe/cf-scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			TunnelName  string   `json:"tunnel_name"`
			Domain      string   `json:"domain"`
			Port        int      `json:"port"`
			Transport   string   `json:"transport"`
			WSPath      string   `json:"ws_path"`
			Secret      string   `json:"secret"`
			Candidates  []string `json:"candidates"`
			MaxSelect   int      `json:"max_select"`
			Stage2Limit int      `json:"stage2_limit"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid cf-scan request"})
			return
		}

		var sec []byte
		domain := strings.TrimSpace(req.Domain)
		port := req.Port
		transport := strings.TrimSpace(req.Transport)
		wsPath := strings.TrimSpace(req.WSPath)

		if strings.TrimSpace(req.Secret) != "" {
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.Secret))
			if err != nil || len(decoded) < 16 {
				writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid probe secret"})
				return
			}
			sec = decoded
		} else if tname := strings.TrimSpace(req.TunnelName); tname != "" {
			if err := validTunnelName(tname); err != nil {
				writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			dir := confDir
			if dir == "" {
				dir = defaultTunnelsDir
			}
			cfg, err := engine.LoadConfig(filepath.Join(dir, tname+".conf"))
			if err != nil {
				writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			if err := cfg.LoadSecret(); err != nil {
				writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			sec = cfg.SecretBytes()
			if domain == "" {
				if cfg.AltServerName != "" {
					domain = cfg.AltServerName
				} else {
					domain = cfg.ServerName
				}
			}
			if port <= 0 {
				addr := cfg.TunnelAddr
				if cfg.AltTarget != "" {
					addr = cfg.AltTarget
				}
				if _, pStr, err := net.SplitHostPort(addr); err == nil {
					port, _ = strconv.Atoi(pStr)
				}
			}
			if transport == "" {
				transport = string(cfg.Transport)
			}
			if wsPath == "" {
				wsPath = cfg.WSPath
			}
		} else {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "secret or tunnel_name required"})
			return
		}

		extendDeadlines(w, 5*time.Minute)
		rep, err := engine.ScanCloudflareCleanIPs(r.Context(), engine.CFScanRequest{
			Domain:      domain,
			Port:        port,
			Transport:   transport,
			WSPath:      wsPath,
			Secret:      sec,
			Candidates:  req.Candidates,
			MaxSelect:   req.MaxSelect,
			Stage2Limit: req.Stage2Limit,
		})
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "report": rep})
	})

	// POST /api/probe/spoof-listen: listen for raw spoofed and normal UDP probe packets.
	mux.HandleFunc("/api/probe/spoof-listen", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			ListenAddr string `json:"listen_addr"`
			Token      string `json:"token"`
			TimeoutMS  int    `json:"timeout_ms"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.ListenAddr == "" || req.Token == "" {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "listen_addr and token required"})
			return
		}
		timeout := time.Duration(req.TimeoutMS) * time.Millisecond
		if timeout <= 0 || timeout > 10*time.Second {
			timeout = 3 * time.Second
		}
		res := engine.RunSpoofProbeListener(r.Context(), req.ListenAddr, req.Token, timeout)
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "result": res})
	})

	// POST /api/probe/spoof-send: send raw spoofed and normal UDP probe packets to peer.
	mux.HandleFunc("/api/probe/spoof-send", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			TargetAddr string `json:"target_addr"`
			SpoofIP    string `json:"spoof_ip"`
			Token      string `json:"token"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.TargetAddr == "" || req.Token == "" {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "target_addr and token required"})
			return
		}
		res := engine.SendSpoofProbePackets(req.TargetAddr, req.SpoofIP, req.Token)
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "result": res})
	})

	// POST /api/explore/listen: open a temporary responder on a set of ports, for
	// the deep scan run from the other server.
	mux.HandleFunc("/api/explore/listen", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Ports []int  `json:"ports"`
			Token string `json:"token"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil || len(req.Token) < 8 || len(req.Token) > 64 {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "ports and a token are needed"})
			return
		}
		if len(req.Ports) == 0 {
			req.Ports = engine.DefaultExplorePorts
		}
		infos, err := startExploreResponder(req.Ports, req.Token)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "ports": infos})
	})

	// POST /api/explore/stop: close the deep scan's responder early.
	mux.HandleFunc("/api/explore/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		stopExploreResponder()
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true})
	})

	// POST /api/explore/run: the deep scan's checks, made from this server.
	mux.HandleFunc("/api/explore/run", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req engine.ExploreRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil || net.ParseIP(req.Host) == nil || req.Token == "" {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "a server address and a token are needed"})
			return
		}
		if len(req.SNIs) > 60 {
			req.SNIs = req.SNIs[:60]
		}
		if len(req.Ports) > 64 {
			req.Ports = req.Ports[:64]
		}
		ctx, cancel := context.WithTimeout(r.Context(), 70*time.Second)
		defer cancel()
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "report": engine.RunExplore(ctx, req)})
	})

	// POST /api/callhome: register or update one panel's callback URL(s) and
	// fingerprint (merging with any other panels already registered on this
	// server). DELETE /api/callhome: remove a specific panel's callback by its
	// certificate fingerprint without disturbing any other panels.
	mux.HandleFunc("/api/callhome", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && r.Method != http.MethodDelete {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			PanelURL         string `json:"panel_url"`
			PanelFingerprint string `json:"panel_fingerprint"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid request"})
			return
		}
		if r.Method == http.MethodDelete {
			if strings.TrimSpace(req.PanelFingerprint) == "" {
				writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "panel_fingerprint is required"})
				return
			}
			if err := configureCallHome("off", req.PanelFingerprint, token, confDir, mux); err != nil {
				writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSONReply(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		if err := configureCallHome(req.PanelURL, req.PanelFingerprint, token, confDir, mux); err != nil {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true})
	})

	// GET /api/directlab/probe: check xray binary, version, and free CF-compatible ports.
	mux.HandleFunc("/api/directlab/probe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		writeJSONReply(w, http.StatusOK, probeDirectLab(confDir))
	})

	// POST /api/directlab/start: start an isolated temporary Direct Config Lab.
	mux.HandleFunc("/api/directlab/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req DirectLabStartRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
			writeJSONReply(w, http.StatusBadRequest, DirectLabStatus{Error: "invalid direct lab start request"})
			return
		}
		extendDeadlines(w, 3*time.Minute)
		st, err := StartDirectLab(req, confDir)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, DirectLabStatus{Error: err.Error()})
			return
		}
		// Keep the /start wire reply tiny (~1 KB, ~530B gzipped) so strict
		// ISP/DPI links never stall on a large initial POST response; the panel
		// fetches the live scorecard via GET /api/directlab/status.
		st.ConfigCount = len(st.Configs)
		st.Configs = nil
		writeJSONReplyGzip(w, r, http.StatusOK, st)
	})

	// GET /api/directlab/status: live status & access-log hit counters for active lab.
	mux.HandleFunc("/api/directlab/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		deployMode := ""
		if r.URL.Query().Get("include_deploy") == "1" {
			deployMode = "all"
		} else if r.URL.Query().Get("deploy_working") == "1" {
			deployMode = "working"
		}
		writeJSONReplyGzip(w, r, http.StatusOK, GetDirectLabStatusOpts(deployMode))
	})

	// GET /api/directlab/deploy?id=<cfgID>: fetch production 3X-UI / sing-box
	// deploy JSON for a single config on demand.
	mux.HandleFunc("/api/directlab/deploy", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		cfgID := strings.TrimSpace(r.URL.Query().Get("id"))
		target, dj, ok := GetDirectLabDeploy(cfgID)
		if !ok {
			writeJSONReply(w, http.StatusNotFound, map[string]any{"ok": false, "error": "deploy config not found"})
			return
		}
		writeJSONReplyGzip(w, r, http.StatusOK, map[string]any{
			"ok":            true,
			"id":            cfgID,
			"deploy_target": target,
			"deploy_json":   dj,
		})
	})

	// POST /api/directlab/stop: stop active lab and wipe all ephemeral certs & files.
	mux.HandleFunc("/api/directlab/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		stopped := StopDirectLab()
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "stopped": stopped})
	})

	// POST /api/directlab/extend: extend the active lab's self-destruct timer.
	mux.HandleFunc("/api/directlab/extend", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			SessionID  string `json:"session_id"`
			AddSeconds int    `json:"add_seconds"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid extend request"})
			return
		}
		st, err := ExtendDirectLab(req.SessionID, req.AddSeconds)
		if err != nil {
			writeJSONReply(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		st.ConfigCount = len(st.Configs)
		st.Configs = nil
		writeJSONReplyGzip(w, r, http.StatusOK, st)
	})

	// POST /api/directlab/push-3xui: one-time API push of a winning inbound JSON
	// into a 3X-UI panel (credentials are strictly in-memory and never saved).
	mux.HandleFunc("/api/directlab/push-3xui", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req Push3XUIRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 128*1024)).Decode(&req); err != nil {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid 3X-UI push request"})
			return
		}
		pctx, pcancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer pcancel()
		res, err := PushInboundTo3XUI(pctx, req)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, res)
	})

	// GET /api/directlab/sub: fetch base64 subscription payload for panel fallback guest portal.
	mux.HandleFunc("/api/directlab/sub", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		gt := strings.TrimSpace(r.URL.Query().Get("token"))
		cip := strings.TrimSpace(r.URL.Query().Get("client_ip"))
		kind := strings.TrimSpace(r.URL.Query().Get("kind"))
		var sub string
		var ok bool
		if kind == "frag" {
			sub, ok = GetDirectLabFragSub(gt, cip)
		} else {
			sub, ok = GetDirectLabSub(gt, cip)
		}
		if !ok {
			writeJSONReply(w, http.StatusNotFound, map[string]any{"ok": false, "error": "no matching direct lab session"})
			return
		}
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "sub": sub})
	})

	// POST /api/directlab/tag: attach a guest visitor label (e.g. "Shiraz - MTN").
	mux.HandleFunc("/api/directlab/tag", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Token    string `json:"token"`
			ClientIP string `json:"client_ip"`
			Label    string `json:"label"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			writeJSONReply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid tag request"})
			return
		}
		if !TagDirectLabVisitor(req.Token, req.ClientIP, req.Label) {
			writeJSONReply(w, http.StatusNotFound, map[string]any{"ok": false, "error": "no matching direct lab session"})
			return
		}
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true})
	})

	// GET /api/tunnels/export: snapshot all tunnel configs and secrets on this server for panel backup.
	mux.HandleFunc("/api/tunnels/export", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		snaps, err := ExportTunnels(confDir)
		if err != nil {
			writeJSONReply(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSONReply(w, http.StatusOK, map[string]any{"ok": true, "tunnels": snaps})
	})

	// POST /api/tunnels/import: restore one tunnel snapshot onto this server.
	mux.HandleFunc("/api/tunnels/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !checkAgentAuth(r, token) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Tunnel     TunnelSnapshot `json:"tunnel"`
			Overwrite  bool           `json:"overwrite"`
			NewLocalIP string         `json:"new_local_ip,omitempty"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
			writeJSONReply(w, http.StatusBadRequest, EdgeResult{Error: "invalid import request: " + err.Error()})
			return
		}
		res, err := ImportTunnel(req.Tunnel, confDir, req.Overwrite, req.NewLocalIP)
		if err != nil {
			res.Error = err.Error()
			writeJSONReply(w, http.StatusUnprocessableEntity, res)
			return
		}
		writeJSONReply(w, http.StatusOK, res)
	})

	registerNetProxyHandlers(mux, token)

	return mux
}

// serveAgent listens on the agent's own port, over TLS with its own certificate.
func serveAgent(listenAddr, certFile, keyFile string, mux http.Handler) error {
	// Prepare TLS certificate
	if certFile == "" || keyFile == "" {
		certFile = "/etc/portbridge/agent.crt"
		keyFile = "/etc/portbridge/agent.key"
	}
	tlsCert, err := engine.EnsureCert(certFile, keyFile, "portbridge-agent")
	if err != nil {
		// Never fall back to plain HTTP: the token that controls this server
		// would travel in the clear.
		return fmt.Errorf("preparing the agent's certificate: %w", err)
	}

	server := &http.Server{
		Addr:    listenAddr,
		Handler: mux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS12,
		},
		// Without these a client that connects and says nothing holds a
		// connection open for ever.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute, // starting a service can take a while
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	log.Printf("[agent] PortBridge management agent listening on https://%s (certificate fingerprint %s)",
		listenAddr, certFingerprint(tlsCert))
	return server.ListenAndServeTLS("", "")
}

// certFingerprint is the SHA-256 of the leaf certificate, in the form a person
// can compare by eye: lower-case hex with colons.
func certFingerprint(c tls.Certificate) string {
	if len(c.Certificate) == 0 {
		return ""
	}
	return fingerprintOf(c.Certificate[0])
}

func fingerprintOf(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return strings.Join(parts, ":")
}

// normalizeFingerprint lets a fingerprint be typed with or without colons, in
// any case.
func normalizeFingerprint(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// agentTrust says how the client decides whether to believe an agent's
// certificate.
//
// The agent's certificate is self-signed, so the usual check cannot work. The
// honest options are to pin the certificate it is known to have, or to say
// plainly that nothing is being checked. Skipping the check by default meant
// anyone on the path could stand in for the agent and collect the token that
// controls the server.
type agentTrust struct {
	Fingerprint string // pin: the certificate must have exactly this fingerprint
	Insecure    bool   // check nothing (asked for explicitly)
}

func makeAgentHTTPClient(trust agentTrust, agentURL string) *http.Client {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case trust.Fingerprint != "":
		want := normalizeFingerprint(trust.Fingerprint)
		// The certificate is checked by its fingerprint instead of by a
		// chain of trust, so the chain check is turned off and replaced.
		tc.InsecureSkipVerify = true
		tc.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("the agent sent no certificate")
			}
			if got := normalizeFingerprint(fingerprintOf(raw[0])); got != want {
				return fmt.Errorf("the agent's certificate does not match the saved fingerprint (it is %s); "+
					"this could be the wrong server or someone in between", got)
			}
			return nil
		}
	case trust.Insecure:
		tc.InsecureSkipVerify = true
	}
	// With the chain of trust out of the picture the name sent is free to be
	// an ordinary one. See agentSNI.
	if tc.InsecureSkipVerify {
		tc.ServerName = agentSNI(agentURL)
	}
	return &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout: 5 * time.Second,
			TLSClientConfig:     tc,
		},
	}
}

// agentDisguiseName is the name sent in the secure handshake when the agent is
// addressed by a bare IP address.
//
// A handshake to an address carries no site name at all, which is itself unusual,
// and some networks reset exactly those. Measured on a real route out of Iran:
// the same request to the same agent was reset at once with no name and answered
// normally with an ordinary one. The agent presents one certificate whatever
// name it is asked for, and the fingerprint pin is what identifies it, so the
// name costs nothing.
const agentDisguiseName = "www.bing.com"

// agentSNI is the name to send for an agent at agentURL: its own name if it has
// one, since a CDN in front of it routes by that, and an ordinary one if it is
// reached by IP address.
func agentSNI(agentURL string) string {
	u, err := url.Parse(agentURL)
	if err != nil {
		return agentDisguiseName
	}
	host := u.Hostname()
	if host == "" || net.ParseIP(host) != nil {
		return agentDisguiseName
	}
	return host
}

// fetchAgentFingerprint connects to an agent without trusting it and reports the
// fingerprint of the certificate it presents, so a person can compare it with
// the one the agent printed and then pin it. Nothing secret is sent.
func fetchAgentFingerprint(agentURL string) (string, error) {
	u, err := url.Parse(agentURL)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not a valid agent address", agentURL)
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", host, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		ServerName:         agentSNI(agentURL),
	})
	if err != nil {
		return "", fmt.Errorf("connecting to %s: %w", host, err)
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errors.New("the agent presented no certificate")
	}
	return fingerprintOf(certs[0].Raw), nil
}

// refuseUnverified turns the certificate error from an agent we could not verify
// into advice someone can act on.
func explainAgentError(err error, trust agentTrust) error {
	if err == nil {
		return nil
	}
	if trust.Fingerprint == "" && !trust.Insecure && strings.Contains(err.Error(), "certificate") {
		return fmt.Errorf("%w\nThe agent uses a self-signed certificate. Pin it with -fingerprint <value> "+
			"(see it with -fetch-fingerprint and compare with what the agent printed when it started)", err)
	}
	return err
}

func agentClientStatus(agentURL, token string, trust agentTrust) error {
	agentURL = strings.TrimRight(agentURL, "/")
	req, err := http.NewRequest(http.MethodGet, agentURL+"/api/status", nil)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := makeAgentHTTPClient(trust, agentURL)
	resp, err := client.Do(req)
	if err != nil {
		return explainAgentError(fmt.Errorf("connecting to agent at %s: %w", agentURL, err), trust)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("agent returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var res struct {
		OK      bool     `json:"ok"`
		Version string   `json:"version"`
		Tunnels []string `json:"tunnels"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return fmt.Errorf("decoding agent response: %w", err)
	}
	fmt.Printf("Agent status: OK (version: %s, active tunnels: %d: %s)\n", res.Version, len(res.Tunnels), strings.Join(res.Tunnels, ", "))
	return nil
}

func agentClientDelete(agentURL, token, tunnelName string, trust agentTrust) error {
	agentURL = strings.TrimRight(agentURL, "/")
	payload, _ := json.Marshal(map[string]string{"name": tunnelName})
	req, err := http.NewRequest(http.MethodPost, agentURL+"/api/tunnel/delete", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := makeAgentHTTPClient(trust, agentURL)
	resp, err := client.Do(req)
	if err != nil {
		return explainAgentError(fmt.Errorf("connecting to agent at %s: %w", agentURL, err), trust)
	}
	defer resp.Body.Close()

	var res struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&res)
	if resp.StatusCode != http.StatusOK || !res.OK {
		if res.Error != "" {
			return fmt.Errorf("remote delete failed: %s", res.Error)
		}
		return fmt.Errorf("remote delete failed with HTTP %d", resp.StatusCode)
	}
	fmt.Printf("Remote agent successfully deleted tunnel %q.\n", tunnelName)
	return nil
}

func agentClientJoin(agentURL, token, code string, trust agentTrust) error {
	return agentClientCode(agentURL, token, code, trust, false)
}

// agentClientUpdate asks the agent to change the ports and settings of a tunnel it
// already has, from a fresh pairing code for it.
func agentClientUpdate(agentURL, token, code string, trust agentTrust) error {
	return agentClientCode(agentURL, token, code, trust, true)
}

func agentClientCode(agentURL, token, code string, trust agentTrust, update bool) error {
	agentURL = strings.TrimRight(agentURL, "/")
	endpoint, what, done := "/api/tunnel/join", "join", "deployed and started"
	if update {
		endpoint, what, done = "/api/tunnel/update", "update", "updated and restarted"
	}
	payload, _ := json.Marshal(map[string]string{"code": code})
	req, err := http.NewRequest(http.MethodPost, agentURL+endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := makeAgentHTTPClient(trust, agentURL)
	resp, err := client.Do(req)
	if err != nil {
		return explainAgentError(fmt.Errorf("connecting to agent at %s: %w", agentURL, err), trust)
	}
	defer resp.Body.Close()

	var res struct {
		OK       bool     `json:"ok"`
		Name     string   `json:"name"`
		Error    string   `json:"error"`
		Message  string   `json:"message"`
		Warnings []string `json:"warnings"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&res)
	if resp.StatusCode != http.StatusOK || !res.OK {
		if res.Error != "" {
			return fmt.Errorf("remote %s failed: %s", what, res.Error)
		}
		if resp.StatusCode == http.StatusNotFound && update {
			return errors.New("the agent on that server is too old to change a tunnel; update PortBridge there first")
		}
		return fmt.Errorf("remote %s failed with HTTP %d", what, resp.StatusCode)
	}
	for _, w := range res.Warnings {
		fmt.Printf("Note from the remote server: %s\n", w)
	}
	fmt.Printf("Remote agent successfully %s tunnel %q.\n", done, res.Name)
	return nil
}

// listSavedAgents prints all agent profiles found in /etc/portbridge/agents.
func listSavedAgents() error {
	agentsDir := "/etc/portbridge/agents"
	entries, err := os.ReadDir(agentsDir)
	var count int
	if err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".conf") {
				alias := strings.TrimSuffix(e.Name(), ".conf")
				p := filepath.Join(agentsDir, e.Name())
				url, _, err := parseAgentClientConfigFile(p)
				if err == nil {
					fmt.Printf("- %s: %s\n", alias, url)
					count++
				}
			}
		}
	}
	if count == 0 {
		if url, _, err := parseAgentClientConfigFile("/etc/portbridge/agent-client.conf"); err == nil && url != "" {
			fmt.Printf("- default: %s\n", url)
			return nil
		}
		fmt.Println("No foreign agent profiles configured.")
	}
	return nil
}

// cmdAgent handles the "portbridge agent" command line.
func CmdAgent(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "setup":
			return cmdAgentSetup(args[1:])
		case "pair-panel":
			return cmdAgentPairPanel(args[1:])
		}
	}
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	confPath := fs.String("config", "/etc/portbridge/agent.conf", "path to agent config file")
	listen := fs.String("listen", "", "listen address (e.g. 0.0.0.0:2083)")
	token := fs.String("token", "", "management authentication token")
	cert := fs.String("cert", "", "TLS certificate path")
	key := fs.String("key", "", "TLS private key path")
	showFP := fs.Bool("fingerprint", false, "print the SHA-256 fingerprint of the agent's certificate and exit")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *confPath != "" {
		if cListen, cToken, cCert, cKey, err := ensureAgentConfigFile(*confPath); err == nil {
			if *listen == "" {
				*listen = cListen
			}
			if *token == "" {
				*token = cToken
			}
			if *cert == "" {
				*cert = cCert
			}
			if *key == "" {
				*key = cKey
			}
		}
	}

	if *showFP {
		certPath, keyPath := *cert, *key
		if certPath == "" || keyPath == "" {
			certPath, keyPath = "/etc/portbridge/agent.crt", "/etc/portbridge/agent.key"
		}
		c, err := engine.EnsureCert(certPath, keyPath, "portbridge-agent")
		if err != nil {
			return fmt.Errorf("preparing the agent's certificate: %w", err)
		}
		fmt.Println(certFingerprint(c))
		return nil
	}

	if *token == "" {
		return errors.New("agent requires -token or token set in config file")
	}
	if *listen == "" {
		*listen = "0.0.0.0:2083"
	}

	// Sweep any stale temporary Direct Config Lab directories or firewall rules
	// left behind by an abrupt reboot or crash.
	SweepStaleDirectLabs(defaultTunnelsDir)

	// Panels this agent should call, if any were set up. Calling panels is in
	// addition to the agent's own HTTPS port, and multiple panels are supported
	// simultaneously so one server can be shared across several web panels.
	allow := updatesAllowedByConfig(*confPath)
	if ac, err := readAgentConfig(*confPath); err == nil {
		if panels := ac.allPanels(); len(panels) > 0 {
			startAllCallHomes(panels, *token, newAgentHandler(*token, defaultTunnelsDir, allow))
		}
	}

	return runAgentServer(*listen, *token, *cert, *key, defaultTunnelsDir, allow)
}

// cmdJoin handles pairing code application locally or against a remote agent.
func CmdJoin(args []string) error {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	agentURL := fs.String("agent-url", "", "remote agent URL (e.g. https://foreign-ip:2083)")
	token := fs.String("token", "", "agent bearer token (visible in the process list; prefer -token-file or PORTBRIDGE_AGENT_TOKEN)")
	tokenFile := fs.String("token-file", "", "read the agent bearer token from this file")
	codeFile := fs.String("code-file", "", "read the pairing code from this file (or - for standard input)")
	confPath := fs.String("agent-config", "", "path to client agent config file (e.g. /etc/portbridge/agent-client.conf)")
	agentAlias := fs.String("agent", "", "named agent profile from /etc/portbridge/agents/<alias>.conf")
	fingerprint := fs.String("fingerprint", "", "SHA-256 fingerprint the agent's certificate must have")
	insecure := fs.Bool("insecure", false, "do not check the agent's certificate at all (not recommended)")
	fetchFP := fs.Bool("fetch-fingerprint", false, "print the fingerprint of the agent's certificate and exit")
	isUpdate := fs.Bool("update", false, "change the ports and settings of a tunnel that already exists, from a new code")
	isDelete := fs.Bool("delete", false, "delete remote tunnel instead of joining")
	isStatus := fs.Bool("status", false, "check status/connectivity to remote agent")
	wantAddresses := fs.Bool("addresses", false, "ask the remote agent for its server's public IPv4 and IPv6 addresses")
	portsList := fs.String("ports", "", "ask the remote agent which of these ports (comma separated) are free on its server")
	isListAgents := fs.Bool("list-agents", false, "list all saved foreign agent profiles")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *isListAgents {
		return listSavedAgents()
	}

	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return fmt.Errorf("reading token file: %w", err)
		}
		*token = strings.TrimSpace(string(b))
	}
	if *token == "" {
		*token = strings.TrimSpace(os.Getenv("PORTBRIDGE_AGENT_TOKEN"))
	}

	profileFP := ""
	if *agentAlias != "" {
		namedPath := filepath.Join("/etc/portbridge/agents", *agentAlias+".conf")
		if _, err := os.Stat(namedPath); err != nil {
			namedPath = *agentAlias
		}
		cURL, cToken, cFP, err := parseAgentClientProfile(namedPath)
		if err != nil {
			return fmt.Errorf("reading agent profile %q: %w", *agentAlias, err)
		}
		if *agentURL == "" {
			*agentURL = cURL
		}
		if *token == "" {
			*token = cToken
		}
		profileFP = cFP
	}

	if *confPath == "" && *agentURL == "" {
		defaultClientConf := "/etc/portbridge/agent-client.conf"
		if _, err := os.Stat(defaultClientConf); err == nil {
			*confPath = defaultClientConf
		} else {
			entries, _ := os.ReadDir("/etc/portbridge/agents")
			var valid []string
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".conf") {
					valid = append(valid, filepath.Join("/etc/portbridge/agents", e.Name()))
				}
			}
			if len(valid) == 1 {
				*confPath = valid[0]
			}
		}
	}
	if *confPath != "" {
		if cURL, cToken, cFP, err := parseAgentClientProfile(*confPath); err == nil {
			if *agentURL == "" {
				*agentURL = cURL
			}
			if *token == "" {
				*token = cToken
			}
			if profileFP == "" {
				profileFP = cFP
			}
		}
	}
	if *fingerprint == "" {
		*fingerprint = profileFP
	}
	trust := agentTrust{Fingerprint: *fingerprint, Insecure: *insecure}
	if trust.Insecure && trust.Fingerprint == "" {
		fmt.Fprintln(os.Stderr, "warning: the agent's certificate is not being checked; anyone between here and there could read the token")
	}

	if *fetchFP {
		if *agentURL == "" {
			return errors.New("-agent-url, -agent, or agent config required for -fetch-fingerprint")
		}
		fp, err := fetchAgentFingerprint(*agentURL)
		if err != nil {
			return err
		}
		fmt.Println(fp)
		return nil
	}

	if *isStatus {
		if *agentURL == "" {
			return errors.New("-agent-url, -agent, or agent config required for -status")
		}
		return agentClientStatus(*agentURL, *token, trust)
	}

	if *portsList != "" {
		if *agentURL == "" {
			return errors.New("-agent-url, -agent, or agent config required for -ports")
		}
		return agentClientPorts(*agentURL, *token, *portsList, trust)
	}

	if *wantAddresses {
		if *agentURL == "" {
			return errors.New("-agent-url, -agent, or agent config required for -addresses")
		}
		return agentClientAddresses(*agentURL, *token, trust)
	}

	if *isDelete {
		if *agentURL == "" {
			return errors.New("-agent-url, -agent, or agent config required for -delete")
		}
		remaining := fs.Args()
		if len(remaining) < 1 {
			return errors.New("tunnel name required: portbridge join -agent-url <url> -token <token> -delete <tunnel_name>")
		}
		name := remaining[0]
		return agentClientDelete(*agentURL, *token, name, trust)
	}

	var code string
	switch {
	case *codeFile == "-":
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
		if err != nil {
			return fmt.Errorf("reading the pairing code: %w", err)
		}
		code = strings.TrimSpace(string(b))
	case *codeFile != "":
		b, err := os.ReadFile(*codeFile)
		if err != nil {
			return fmt.Errorf("reading the pairing code: %w", err)
		}
		code = strings.TrimSpace(string(b))
	default:
		remaining := fs.Args()
		if len(remaining) < 1 {
			return errors.New("pairing code is required: portbridge join [flags] <code>")
		}
		code = remaining[0]
	}

	if *agentURL != "" {
		if *isUpdate {
			return agentClientUpdate(*agentURL, *token, code, trust)
		}
		return agentClientJoin(*agentURL, *token, code, trust)
	}

	p, err := decodePairingCode(code)
	if err != nil {
		return fmt.Errorf("parsing pairing code: %w", err)
	}

	if *isUpdate {
		var warns []string
		if err := updatePairingData(p, defaultTunnelsDir, &warns); err != nil {
			return err
		}
		for _, w := range warns {
			fmt.Printf("Note: %s\n", w)
		}
		fmt.Printf("Updated and restarted tunnel %q.\n", p.Name)
		return nil
	}

	var joinWarns []string
	if err := applyPairingWarn(p, defaultTunnelsDir, &joinWarns); err != nil {
		return err
	}
	for _, w := range joinWarns {
		fmt.Printf("Note: %s\n", w)
	}
	fmt.Printf("Successfully joined and activated tunnel %q (role: origin, mode: %s)\n", p.Name, p.Mode)
	return nil
}

var (
	probeMu      sync.Mutex
	activeProbes = map[string]*engine.ProbeListener{}
)

func registerProbeListener(pl *engine.ProbeListener) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	id := hex.EncodeToString(b[:])
	probeMu.Lock()
	activeProbes[id] = pl
	probeMu.Unlock()
	time.AfterFunc(300*time.Second, func() {
		stopProbeListener(id)
	})
	return id
}

// The deep scan's responder. Only one at a time; a new scan replaces the last,
// and it closes by itself after exploreResponderTTL.
var (
	exploreMu        sync.Mutex
	exploreResponder *engine.ExploreResponder
)

const exploreResponderTTL = 90 * time.Second

func startExploreResponder(ports []int, token string) ([]engine.ExplorePortInfo, error) {
	exploreMu.Lock()
	defer exploreMu.Unlock()
	if exploreResponder != nil {
		exploreResponder.Close()
		exploreResponder = nil
	}
	r, infos, err := engine.StartExploreResponder(ports, token, exploreResponderTTL)
	if err != nil {
		return nil, err
	}
	exploreResponder = r
	return infos, nil
}

func stopExploreResponder() {
	exploreMu.Lock()
	defer exploreMu.Unlock()
	if exploreResponder != nil {
		exploreResponder.Close()
		exploreResponder = nil
	}
}

func stopProbeListener(id string) {
	if id == "" {
		return
	}
	probeMu.Lock()
	pl := activeProbes[id]
	delete(activeProbes, id)
	probeMu.Unlock()
	if pl != nil {
		pl.Close()
	}
}
