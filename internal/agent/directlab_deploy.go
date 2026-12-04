package agent

// Production deployment helpers for Direct Config Lab winners:
//   - Generates clean, paste-ready 3X-UI Import Inbound JSON (model.Inbound)
//     and standalone sing-box server JSON (never leaking internal lab loopback
//     ports, PROXY protocol headers, or temporary /run/portbridge-lab paths).
//   - Optional one-time PushInboundTo3XUI API helper that logs into a 3X-UI
//     panel in memory and calls /panel/api/inbounds/add without ever saving
//     credentials to disk.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

// Push3XUIRequest sends a single generated inbound JSON directly to a 3X-UI
// panel's API using one-time credentials that are never stored or logged.
type Push3XUIRequest struct {
	PanelURL      string `json:"panel_url"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	TwoFactorCode string `json:"two_factor_code,omitempty"`
	AllowInsecure bool   `json:"allow_insecure"`
	InboundJSON   string `json:"inbound_json"`
	Remark        string `json:"remark,omitempty"`
	Port          int    `json:"port,omitempty"`
	CertPath      string `json:"cert_path,omitempty"`
	KeyPath       string `json:"key_path,omitempty"`
	FreshCreds    bool   `json:"fresh_creds"`
}

// Push3XUIResult reports the created 3X-UI inbound metadata.
type Push3XUIResult struct {
	OK        bool   `json:"ok"`
	InboundID int    `json:"inbound_id,omitempty"`
	Remark    string `json:"remark,omitempty"`
	Port      int    `json:"port,omitempty"`
	Message   string `json:"message,omitempty"`
}

// build3XUIInboundJSON produces a clean 3X-UI "Import Inbound" JSON document
// (matching MHSanaei/3x-ui model.Inbound) with production-ready settings and
// streamSettings serialized as JSON strings.
func build3XUIInboundJSON(remark string, port int, protocol string, settings, streamSettings map[string]any) string {
	cleanSettings := deepCopyMap(settings)
	// Strip internal lab-only fallback destinations pointing to localhost decoy ports.
	if protocol == "vless" || protocol == "trojan" {
		if _, has := cleanSettings["fallbacks"]; has {
			cleanSettings["fallbacks"] = []any{}
		}
	}
	// Mark clients enabled and use a clean production email label.
	if rawClients, ok := cleanSettings["clients"]; ok {
		if list := toMapSlice(rawClients); len(list) > 0 {
			for i := range list {
				list[i]["enable"] = true
				list[i]["email"] = fmt.Sprintf("user-%d", i+1)
				if protocol == "vmess" {
					list[i]["alterId"] = 0
				}
			}
			cleanSettings["clients"] = list
		}
	}

	cleanStream := deepCopyMap(streamSettings)
	// Strip internal SNI-mux acceptProxyProtocol flags so 3X-UI listens directly on public port.
	for _, k := range []string{"tcpSettings", "wsSettings", "httpupgradeSettings"} {
		if m, ok := cleanStream[k].(map[string]any); ok {
			delete(m, "acceptProxyProtocol")
		}
	}
	// Replace ephemeral /run/portbridge-lab cert paths with clean production placeholders.
	if tlsMap, ok := cleanStream["tlsSettings"].(map[string]any); ok {
		sni, _ := tlsMap["serverName"].(string)
		if sni == "" {
			sni = "your-domain.com"
		}
		tlsMap["certificates"] = []map[string]any{
			{
				"certificateFile": "/etc/letsencrypt/live/" + sni + "/fullchain.pem",
				"keyFile":         "/etc/letsencrypt/live/" + sni + "/privkey.pem",
			},
		}
	}

	settingsStr := mustCompactJSON(cleanSettings)
	streamStr := mustCompactJSON(cleanStream)
	sniffStr := `{"enabled":true,"destOverride":["http","tls","quic","fakedns"],"metadataOnly":false,"routeOnly":false}`

	inbound := map[string]any{
		"up":             0,
		"down":           0,
		"total":          0,
		"remark":         remark,
		"enable":         true,
		"expiryTime":     0,
		"listen":         "",
		"port":           port,
		"protocol":       protocol,
		"settings":       settingsStr,
		"streamSettings": streamStr,
		"sniffing":       sniffStr,
	}
	raw, err := json.MarshalIndent(inbound, "", "  ")
	if err != nil {
		return ""
	}
	return string(raw)
}

// buildReality3XUIStreamSettings constructs a 3X-UI-compatible realitySettings
// block (including client-facing settings.publicKey/fingerprint/spiderX).
func buildReality3XUIStreamSettings(network, sni, path, grpcSvc, privKey, pubKey, sid string) map[string]any {
	ss := map[string]any{
		"network":  network,
		"security": "reality",
		"realitySettings": map[string]any{
			"show":        false,
			"xver":        0,
			"dest":        sni + ":443",
			"serverNames": []string{sni},
			"privateKey":  privKey,
			"minClient":   "",
			"maxClient":   "",
			"maxTimediff": 0,
			"shortIds":    []string{sid},
			"settings": map[string]any{
				"publicKey":   pubKey,
				"fingerprint": "chrome",
				"serverName":  "",
				"spiderX":     "/",
			},
		},
	}
	switch network {
	case "tcp":
		ss["tcpSettings"] = map[string]any{"header": map[string]any{"type": "none"}}
	case "xhttp":
		ss["xhttpSettings"] = map[string]any{"path": path, "mode": "auto"}
	case "splithttp":
		ss["splithttpSettings"] = map[string]any{"path": path}
	case "grpc":
		ss["grpcSettings"] = map[string]any{"serviceName": grpcSvc, "multiMode": false}
	}
	return ss
}

// buildSingBoxDeployJSON emits a standalone production sing-box config snippet
// for Hysteria2, TUIC v5, or AnyTLS with clean certificate path placeholders.
func buildSingBoxDeployJSON(inbound map[string]any, sni string) string {
	clean := deepCopyMap(inbound)
	if sni == "" {
		sni = "your-domain.com"
	}
	if tlsMap, ok := clean["tls"].(map[string]any); ok {
		tlsMap["certificate_path"] = "/etc/letsencrypt/live/" + sni + "/fullchain.pem"
		tlsMap["key_path"] = "/etc/letsencrypt/live/" + sni + "/privkey.pem"
	}
	cfg := map[string]any{
		"log":       map[string]any{"level": "info", "timestamp": true},
		"inbounds":  []map[string]any{clean},
		"outbounds": []map[string]any{{"type": "direct", "tag": "direct"}},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return ""
	}
	return string(raw)
}

func deepCopyMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	b, err := json.Marshal(in)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return map[string]any{}
	}
	return out
}

func toMapSlice(v any) []map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out []map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return out
}

func mustCompactJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// PushInboundTo3XUI authenticates once against a 3X-UI panel (using ephemeral
// in-memory cookies) and creates the requested inbound via /panel/api/inbounds/add.
func PushInboundTo3XUI(ctx context.Context, req Push3XUIRequest) (Push3XUIResult, error) {
	var empty Push3XUIResult
	rawURL := strings.TrimRight(strings.TrimSpace(req.PanelURL), "/")
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return empty, errors.New("enter a valid 3X-UI panel URL starting with http:// or https://")
	}
	user := strings.TrimSpace(req.Username)
	if user == "" || req.Password == "" {
		return empty, errors.New("enter both your 3X-UI username and password")
	}
	if strings.TrimSpace(req.InboundJSON) == "" {
		return empty, errors.New("missing 3X-UI inbound JSON payload")
	}

	var inbound map[string]any
	if err := json.Unmarshal([]byte(req.InboundJSON), &inbound); err != nil {
		return empty, fmt.Errorf("invalid 3X-UI inbound JSON: %w", err)
	}
	if rem := strings.TrimSpace(req.Remark); rem != "" {
		inbound["remark"] = rem
	}
	if req.Port > 0 {
		if req.Port < 1 || req.Port > 65535 {
			return empty, errors.New("port must be between 1 and 65535")
		}
		inbound["port"] = req.Port
	}
	if err := customize3XUIInboundForPush(inbound, strings.TrimSpace(req.CertPath), strings.TrimSpace(req.KeyPath), req.FreshCreds); err != nil {
		return empty, err
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return empty, err
	}
	client := &http.Client{
		Jar:     jar,
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: req.AllowInsecure},
		},
	}

	// 1. Login to 3X-UI panel (session cookie kept strictly in memory).
	form := url.Values{}
	form.Set("username", user)
	form.Set("password", req.Password)
	if code := strings.TrimSpace(req.TwoFactorCode); code != "" {
		form.Set("twoFactorCode", code)
	}
	loginReq, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL+"/login", strings.NewReader(form.Encode()))
	if err != nil {
		return empty, err
	}
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginResp, err := client.Do(loginReq)
	if err != nil {
		return empty, fmt.Errorf("could not reach 3X-UI panel: %w", err)
	}
	loginBody, _ := io.ReadAll(io.LimitReader(loginResp.Body, 64*1024))
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		return empty, fmt.Errorf("3X-UI login returned HTTP %d — check the panel URL and base path", loginResp.StatusCode)
	}
	var loginRes struct {
		Success bool   `json:"success"`
		Msg     string `json:"msg"`
	}
	if err := json.Unmarshal(loginBody, &loginRes); err != nil || !loginRes.Success {
		msg := strings.TrimSpace(loginRes.Msg)
		if msg == "" {
			msg = "3X-UI rejected the login (verify username, password, 2FA code, and base path)"
		}
		return empty, errors.New(msg)
	}

	// 2. Push inbound via POST /panel/api/inbounds/add.
	payload, err := json.Marshal(inbound)
	if err != nil {
		return empty, err
	}
	addReq, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL+"/panel/api/inbounds/add", bytes.NewReader(payload))
	if err != nil {
		return empty, err
	}
	addReq.Header.Set("Content-Type", "application/json")
	addResp, err := client.Do(addReq)
	if err != nil {
		return empty, fmt.Errorf("sending inbound to 3X-UI: %w", err)
	}
	addBody, _ := io.ReadAll(io.LimitReader(addResp.Body, 128*1024))
	addResp.Body.Close()
	if addResp.StatusCode != http.StatusOK {
		return empty, fmt.Errorf("3X-UI returned HTTP %d when creating inbound", addResp.StatusCode)
	}
	var addRes struct {
		Success bool   `json:"success"`
		Msg     string `json:"msg"`
		Obj     struct {
			ID     int    `json:"id"`
			Remark string `json:"remark"`
			Port   int    `json:"port"`
		} `json:"obj"`
	}
	if err := json.Unmarshal(addBody, &addRes); err != nil {
		return empty, fmt.Errorf("unexpected response from 3X-UI: %s", strings.TrimSpace(string(addBody)))
	}
	if !addRes.Success {
		msg := strings.TrimSpace(addRes.Msg)
		if msg == "" {
			msg = "3X-UI refused to create the inbound (check if the port is already used)"
		}
		return empty, errors.New(msg)
	}
	rem, _ := inbound["remark"].(string)
	if addRes.Obj.Remark != "" {
		rem = addRes.Obj.Remark
	}
	port := req.Port
	if addRes.Obj.Port > 0 {
		port = addRes.Obj.Port
	}
	return Push3XUIResult{
		OK:        true,
		InboundID: addRes.Obj.ID,
		Remark:    rem,
		Port:      port,
		Message:   addRes.Msg,
	}, nil
}

// customize3XUIInboundForPush optionally updates TLS certificate file paths
// and rotates embedded client UUIDs/passwords/Reality keys so production
// inbounds never reuse ephemeral lab secrets.
func customize3XUIInboundForPush(inbound map[string]any, certPath, keyPath string, freshCreds bool) error {
	proto, _ := inbound["protocol"].(string)

	// Parse settings (string or object)
	var settings map[string]any
	switch v := inbound["settings"].(type) {
	case string:
		_ = json.Unmarshal([]byte(v), &settings)
	case map[string]any:
		settings = v
	}
	if settings != nil && freshCreds {
		switch proto {
		case "vless", "vmess":
			if clients := toMapSlice(settings["clients"]); len(clients) > 0 {
				for i := range clients {
					clients[i]["id"] = labNewUUID()
				}
				settings["clients"] = clients
			}
		case "trojan":
			if clients := toMapSlice(settings["clients"]); len(clients) > 0 {
				for i := range clients {
					clients[i]["password"] = "tr_" + labRandHex(10)
				}
				settings["clients"] = clients
			}
		case "shadowsocks":
			if _, ok := settings["password"]; ok {
				settings["password"] = labNewSS2022Key()
			}
		}
		inbound["settings"] = mustCompactJSON(settings)
	}

	// Parse streamSettings (string or object)
	var stream map[string]any
	switch v := inbound["streamSettings"].(type) {
	case string:
		_ = json.Unmarshal([]byte(v), &stream)
	case map[string]any:
		stream = v
	}
	if stream != nil {
		changed := false
		if certPath != "" || keyPath != "" {
			if tlsMap, ok := stream["tlsSettings"].(map[string]any); ok {
				certs := toMapSlice(tlsMap["certificates"])
				if len(certs) == 0 {
					certs = []map[string]any{{}}
				}
				if certPath != "" {
					certs[0]["certificateFile"] = certPath
				}
				if keyPath != "" {
					certs[0]["keyFile"] = keyPath
				}
				tlsMap["certificates"] = certs
				changed = true
			}
		}
		if freshCreds {
			if realMap, ok := stream["realitySettings"].(map[string]any); ok {
				if priv, pub, err := labNewRealityKeyPair(); err == nil {
					sid := labRandHex(4)
					realMap["privateKey"] = priv
					realMap["shortIds"] = []string{sid}
					if sub, ok := realMap["settings"].(map[string]any); ok {
						sub["publicKey"] = pub
					}
					changed = true
				}
			}
		}
		if changed {
			inbound["streamSettings"] = mustCompactJSON(stream)
		}
	}
	return nil
}
