package panel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nima786/portbridge/internal/agent"
)

type mockCFState struct {
	mu         sync.Mutex
	nextID     int
	failDelete bool
	records    map[string]cfRecordView
	created    []cfRecordView
	deleted    []string
}

func startMockCFServer(t *testing.T, zoneID, zoneName string) (*httptest.Server, *mockCFState) {
	t.Helper()
	st := &mockCFState{records: map[string]cfRecordView{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && p == "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": zoneID, "name": zoneName, "status": "active"}},
			})
		case r.Method == http.MethodGet && p == "/zones/"+zoneID+"/dns_records":
			wantName := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("name")))
			st.mu.Lock()
			var list []cfRecordView
			for _, rec := range st.records {
				if wantName == "" || strings.EqualFold(rec.Name, wantName) {
					list = append(list, rec)
				}
			}
			st.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": list})
		case r.Method == http.MethodPost && p == "/zones/"+zoneID+"/dns_records":
			var req cfRecordPayload
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			st.mu.Lock()
			st.nextID++
			id := fmt.Sprintf("rec_%d", st.nextID)
			prox := false
			if req.Proxied != nil {
				prox = *req.Proxied
			}
			rec := cfRecordView{
				ID:      id,
				ZoneID:  zoneID,
				Type:    req.Type,
				Name:    strings.ToLower(req.Name),
				Content: req.Content,
				Proxied: prox,
				TTL:     req.TTL,
				Comment: req.Comment,
			}
			st.records[id] = rec
			st.created = append(st.created, rec)
			st.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": rec})
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/zones/"+zoneID+"/dns_records/"):
			recID := strings.TrimPrefix(p, "/zones/"+zoneID+"/dns_records/")
			st.mu.Lock()
			fail := st.failDelete
			if !fail {
				delete(st.records, recID)
				st.deleted = append(st.deleted, recID)
			}
			st.mu.Unlock()
			if fail {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"message": "temporary cf outage"}}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": recID}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	prev := cfAPIBase
	cfAPIBase = srv.URL
	t.Cleanup(func() { cfAPIBase = prev })
	return srv, st
}

// startMockACMEServer implements a minimal RFC 8555 ACME DNS-01 server so tests
// exercise real golang.org/x/crypto/acme DNS-01 ordering, TXT creation, and cert issuance.
func startMockACMEServer(t *testing.T) *httptest.Server {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"Test ACME CA"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create mock CA: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	var mu sync.Mutex
	var lastCertDER []byte
	var orderDomains []string
	validAuthz := map[int]bool{}
	var baseURL string

	decodeJWS := func(r *http.Request) []byte {
		var env struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&env)
		raw, _ := base64.RawURLEncoding.DecodeString(env.Payload)
		return raw
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce-12345")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/directory":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   baseURL + "/nonce",
				"newAccount": baseURL + "/account",
				"newOrder":   baseURL + "/order",
			})
		case r.URL.Path == "/nonce":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/account":
			w.Header().Set("Location", baseURL+"/acct/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
		case r.URL.Path == "/order":
			payload := decodeJWS(r)
			var req struct {
				Identifiers []struct {
					Type  string `json:"type"`
					Value string `json:"value"`
				} `json:"identifiers"`
			}
			_ = json.Unmarshal(payload, &req)
			mu.Lock()
			orderDomains = nil
			var authzs []string
			for i, id := range req.Identifiers {
				orderDomains = append(orderDomains, id.Value)
				authzs = append(authzs, fmt.Sprintf("%s/authz/%d", baseURL, i))
			}
			mu.Unlock()
			w.Header().Set("Location", baseURL+"/order/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "ready",
				"identifiers":    req.Identifiers,
				"authorizations": authzs,
				"finalize":       baseURL + "/finalize/1",
			})
		case r.URL.Path == "/order/1":
			mu.Lock()
			hasCert := len(lastCertDER) > 0
			mu.Unlock()
			resp := map[string]any{
				"status":   "ready",
				"finalize": baseURL + "/finalize/1",
			}
			if hasCert {
				resp["status"] = "valid"
				resp["certificate"] = baseURL + "/cert/1"
			}
			_ = json.NewEncoder(w).Encode(resp)
		case strings.HasPrefix(r.URL.Path, "/authz/"):
			idxStr := strings.TrimPrefix(r.URL.Path, "/authz/")
			idx := 0
			_, _ = fmt.Sscanf(idxStr, "%d", &idx)
			mu.Lock()
			dom := ""
			if idx >= 0 && idx < len(orderDomains) {
				dom = orderDomains[idx]
			}
			st := "pending"
			if validAuthz[idx] {
				st = "valid"
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     st,
				"identifier": map[string]string{"type": "dns", "value": dom},
				"challenges": []map[string]any{
					{
						"type":   "dns-01",
						"status": st,
						"url":    fmt.Sprintf("%s/chal/%d", baseURL, idx),
						"token":  fmt.Sprintf("tok-%d-%s", idx, strings.ReplaceAll(dom, ".", "-")),
					},
				},
			})
		case strings.HasPrefix(r.URL.Path, "/chal/"):
			idxStr := strings.TrimPrefix(r.URL.Path, "/chal/")
			idx := 0
			_, _ = fmt.Sscanf(idxStr, "%d", &idx)
			_ = decodeJWS(r)
			mu.Lock()
			validAuthz[idx] = true
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
		case r.URL.Path == "/finalize/1":
			payload := decodeJWS(r)
			var req struct {
				CSR string `json:"csr"`
			}
			_ = json.Unmarshal(payload, &req)
			csrDER, _ := base64.RawURLEncoding.DecodeString(req.CSR)
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(42),
				Subject:      csr.Subject,
				DNSNames:     csr.DNSNames,
				NotBefore:    time.Now().Add(-time.Minute),
				NotAfter:     time.Now().Add(90 * 24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			mu.Lock()
			lastCertDER = der
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":      "valid",
				"certificate": baseURL + "/cert/1",
			})
		case r.URL.Path == "/cert/1":
			mu.Lock()
			der := lastCertDER
			mu.Unlock()
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = fmt.Fprintf(w, "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n",
				base64.StdEncoding.EncodeToString(der))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	baseURL = srv.URL
	t.Cleanup(srv.Close)

	prevDir := labACMEDirOverride
	prevSkip := labSkipDNSWaitOverride
	labACMEDirOverride = srv.URL + "/directory"
	labSkipDNSWaitOverride = true
	t.Cleanup(func() {
		labACMEDirOverride = prevDir
		labSkipDNSWaitOverride = prevSkip
	})
	return srv
}

func TestDirectLabEndToEndCloudflareDNS01AndAutoCleanup(t *testing.T) {
	t.Cleanup(func() { agent.StopDirectLab() })
	restoreXray := agent.SetLabXrayStartForTest(func(_ context.Context, _, _ string) (*exec.Cmd, error) {
		return nil, nil
	})
	t.Cleanup(restoreXray)
	restoreSB := agent.SetLabSingBoxStartForTest(func(_ context.Context, _, _ string) (*exec.Cmd, error) {
		return nil, nil
	})
	t.Cleanup(restoreSB)

	const zoneID = "zone123"
	const zoneName = "example.com"
	_, cfState := startMockCFServer(t, zoneID, zoneName)
	startMockACMEServer(t)

	p := newTestPanel(t)
	ts := startPanel(t, p)

	// Save a Cloudflare API account in panel store.
	sealedCF, err := p.store.seal("cf_token_test_1234567890")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.store.update(func(st *State) error {
		st.ThisName = "Aeza-Direct"
		st.ThisGroup = GroupForeign
		st.CFAccounts = append(st.CFAccounts, CFAccount{
			ID: "cf1", Name: "Main CF", TokenEnc: sealedCF, Hint: "7890", Added: time.Now().UTC(),
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Add a remote Foreign server backed by a real in-process agent TLS server.
	const tok = "pba_lab_agent"
	agentSrv := httptest.NewTLSServer(agent.NewHandler(tok, t.TempDir(), nil))
	t.Cleanup(agentSrv.Close)
	srv := addTestServer(t, p, Server{
		ID:          "aeza1",
		Name:        "Aeza",
		Group:       GroupForeign,
		Address:     "79.137.202.176",
		AgentURL:    agentSrv.URL,
		Fingerprint: fingerprintOf(agentSrv.Certificate().Raw),
	}, tok)

	b := newBrowser(t, ts)
	if code := b.login("admin", testPassword); code != http.StatusOK {
		t.Fatalf("login failed: %d", code)
	}

	// 1. Start Direct Config Lab with Cloudflare auto-DNS + Let's Encrypt DNS-01.
	code, resp, _ := b.do(http.MethodPost, "/api/directlab/start", map[string]any{
		"server_id":        srv.ID,
		"ttl_minutes":      30,
		"cf_account_id":    "cf1",
		"cf_zone_id":       zoneID,
		"cf_zone_name":     zoneName,
		"direct_sub":       "dl-aeza",
		"cdn_sub":          "cf-aeza",
		"include_reality":  true,
		"include_direct":   true,
		"include_cdn":      true,
		"include_plain":    true,
		"include_udp":      true,
		"include_fragment": true,
		"include_nextgen":  true,
		"reality_snis":     []string{"www.speedtest.net", "dl.google.com"},
	}, nil)
	if code != http.StatusAccepted {
		t.Fatalf("start directlab failed: %d %+v", code, resp)
	}
	jobID, _ := resp["job"].(string)
	jv := waitJob(t, p, jobID)
	if jv.Error != "" {
		t.Fatalf("directlab job failed: %s\nlines:\n%s", jv.Error, strings.Join(jv.Lines, "\n"))
	}
	sessID := jv.ServerID
	if sessID == "" {
		t.Fatalf("expected session ID in completed job")
	}

	// Verify Cloudflare created temporary A records (DNS-only + Proxied) AND deleted _acme-challenge TXT records!
	cfState.mu.Lock()
	var sawDirectA, sawCDNA, sawTXTCreated bool
	var remainingTXT int
	for _, r := range cfState.created {
		if r.Type == "A" && r.Name == "dl-aeza.example.com" && !r.Proxied && r.Content == "79.137.202.176" {
			sawDirectA = true
		}
		if r.Type == "A" && r.Name == "cf-aeza.example.com" && r.Proxied && r.Content == "79.137.202.176" {
			sawCDNA = true
		}
		if r.Type == "TXT" && strings.HasPrefix(r.Name, "_acme-challenge.") {
			sawTXTCreated = true
		}
	}
	for _, r := range cfState.records {
		if r.Type == "TXT" {
			remainingTXT++
		}
	}
	cfState.mu.Unlock()
	if !sawDirectA || !sawCDNA || !sawTXTCreated {
		t.Fatalf("expected direct A, CDN A, and ACME TXT records created: direct=%v cdn=%v txt=%v", sawDirectA, sawCDNA, sawTXTCreated)
	}
	if remainingTXT != 0 {
		t.Fatalf("expected all _acme-challenge TXT records auto-deleted after issuance, %d left", remainingTXT)
	}

	// 2. Verify GET /api/directlab returns active session & live status, and
	// GET /api/me + GET /api/servers expose directlab_count=1 immediately.
	code, meResp, _ := b.do(http.MethodGet, "/api/me", nil, nil)
	if code != http.StatusOK || meResp["directlab_count"] != float64(1) {
		t.Fatalf("GET /api/me directlab_count = %v (code %d), want 1", meResp["directlab_count"], code)
	}
	code, srvsResp, _ := b.do(http.MethodGet, "/api/servers", nil, nil)
	if code != http.StatusOK || srvsResp["directlab_count"] != float64(1) {
		t.Fatalf("GET /api/servers directlab_count = %v (code %d), want 1", srvsResp["directlab_count"], code)
	}
	code, listResp, _ := b.do(http.MethodGet, "/api/directlab", nil, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/directlab failed: %d", code)
	}
	labs, _ := listResp["labs"].([]any)
	if len(labs) != 1 {
		t.Fatalf("expected 1 active lab, got %d", len(labs))
	}
	sessions := p.store.get().DirectLabs
	if len(sessions) != 1 || sessions[0].CertSource != "letsencrypt-dns01" {
		t.Fatalf("unexpected persisted session: %+v", sessions)
	}
	guestToken := sessions[0].GuestToken

	// 3. Verify Zero-Login Public Guest Portal (unauthenticated client, NO cookie!).
	anonClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	respGuest, err := anonClient.Get(ts.URL + "/lab/" + guestToken)
	if err != nil {
		t.Fatal(err)
	}
	guestHTML, _ := io.ReadAll(respGuest.Body)
	respGuest.Body.Close()
	if respGuest.StatusCode != http.StatusOK || !strings.Contains(string(guestHTML), "Direct Network Compatibility Test") {
		t.Fatalf("guest page failed: %d", respGuest.StatusCode)
	}

	respSub, err := anonClient.Get(ts.URL + "/lab/" + guestToken + "/sub")
	if err != nil {
		t.Fatal(err)
	}
	subBody, _ := io.ReadAll(respSub.Body)
	respSub.Body.Close()
	if respSub.StatusCode != http.StatusOK || len(subBody) < 50 {
		t.Fatalf("guest sub failed: %d", respSub.StatusCode)
	}
	subPlain, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(subBody)))
	if err != nil {
		t.Fatalf("decode guest sub: %v", err)
	}
	for _, want := range []string{
		"type=kcp&security=none&headerType=wireguard", "mode=packet-up",
		"sni=www.speedtest.net", "downloadSettings",
		"fragment=10-20%2C10-20%2Ctlshello",
		"hy2://", "obfs=salamander", "tuic://", "anytls://",
	} {
		if !strings.Contains(string(subPlain), want) {
			t.Fatalf("expected %q in guest subscription", want)
		}
	}

	respFragSub, err := anonClient.Get(ts.URL + "/lab/" + guestToken + "/sub-frag")
	if err != nil {
		t.Fatal(err)
	}
	fragBody, _ := io.ReadAll(respFragSub.Body)
	respFragSub.Body.Close()
	if respFragSub.StatusCode != http.StatusOK || !strings.Contains(string(fragBody), `"tlshello"`) {
		t.Fatalf("guest /sub-frag failed: %d", respFragSub.StatusCode)
	}

	respFragQR, err := anonClient.Get(ts.URL + "/lab/" + guestToken + "/qr-frag.svg")
	if err != nil {
		t.Fatal(err)
	}
	fragQRBody, _ := io.ReadAll(respFragQR.Body)
	respFragQR.Body.Close()
	if respFragQR.StatusCode != http.StatusOK || !strings.HasPrefix(string(fragQRBody), "<svg ") {
		t.Fatalf("guest /qr-frag.svg failed: %d", respFragQR.StatusCode)
	}

	respQR, err := anonClient.Get(ts.URL + "/lab/" + guestToken + "/qr.svg")
	if err != nil {
		t.Fatal(err)
	}
	qrBody, _ := io.ReadAll(respQR.Body)
	respQR.Body.Close()
	if respQR.StatusCode != http.StatusOK || !strings.HasPrefix(string(qrBody), "<svg ") {
		t.Fatalf("guest QR SVG failed: %d", respQR.StatusCode)
	}

	respTag, err := anonClient.PostForm(ts.URL+"/lab/"+guestToken+"/tag", url.Values{"label": {"Shiraz - MTN"}})
	if err != nil {
		t.Fatal(err)
	}
	respTag.Body.Close()
	if respTag.StatusCode != http.StatusSeeOther {
		t.Fatalf("guest tag POST expected 303, got %d", respTag.StatusCode)
	}

	// Wrong guest token must return 404.
	respWrong, err := anonClient.Get(ts.URL + "/lab/wrong-token-xyz")
	if err != nil {
		t.Fatal(err)
	}
	respWrong.Body.Close()
	if respWrong.StatusCode != http.StatusNotFound {
		t.Fatalf("wrong guest token expected 404, got %d", respWrong.StatusCode)
	}

	// Verify 5 MiB anti-throttling check endpoint works via guest link.
	respSpeed, err := anonClient.Get(ts.URL + "/lab/" + guestToken + "/speedtest")
	if err != nil {
		t.Fatal(err)
	}
	speedBytes, _ := io.ReadAll(respSpeed.Body)
	respSpeed.Body.Close()
	if respSpeed.StatusCode != http.StatusOK || len(speedBytes) != 5*1024*1024 {
		t.Fatalf("guest /speedtest failed: HTTP %d, %d bytes", respSpeed.StatusCode, len(speedBytes))
	}

	// Verify POST /api/directlab/{id}/extend extends TTL cleanly.
	code, extResp, _ := b.do(http.MethodPost, "/api/directlab/"+sessID+"/extend", map[string]any{"add_minutes": 30}, nil)
	if code != http.StatusOK || extResp["ok"] != true {
		t.Fatalf("extend lab failed: %d %+v", code, extResp)
	}

	// Verify on-demand GET /api/directlab/{id}/deploy/{cfg} fetches 3X-UI JSON cleanly.
	code, depResp, _ := b.do(http.MethodGet, "/api/directlab/"+sessID+"/deploy/c01-reality-tcp", nil, nil)
	if code != http.StatusOK || depResp["deploy_target"] != "3x-ui" || !strings.Contains(fmt.Sprint(depResp["deploy_json"]), "realitySettings") {
		t.Fatalf("GET /api/directlab/%s/deploy/c01-reality-tcp failed: %d %+v", sessID, code, depResp)
	}

	// Verify one-time Push to 3X-UI endpoint works against a mock 3X-UI API.
	mock3XUI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/login":
			http.SetCookie(w, &http.Cookie{Name: "3x-ui", Value: "tok", Path: "/"})
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		case "/panel/api/inbounds/add":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": map[string]any{"id": 7, "remark": "LabWinner", "port": 9443}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mock3XUI.Close()
	code, pushResp, _ := b.do(http.MethodPost, "/api/directlab/push-3xui", map[string]any{
		"server_id":      "direct",
		"panel_url":      mock3XUI.URL,
		"username":       "admin",
		"password":       "pw",
		"allow_insecure": true,
		"inbound_json":   `{"remark":"r","port":2053,"protocol":"vless","settings":"{\"clients\":[{\"id\":\"11111111-1111-1111-1111-111111111111\"}],\"decryption\":\"none\"}","streamSettings":"{\"network\":\"tcp\",\"security\":\"none\"}"}`,
		"remark":         "LabWinner",
		"port":           9443,
		"fresh_creds":    true,
	}, nil)
	if code != http.StatusOK || pushResp["inbound_id"] != float64(7) {
		t.Fatalf("POST /api/directlab/push-3xui failed: %d %+v", code, pushResp)
	}

	// 4. Stop & Wipe Lab: archives final report into DirectLabHistory, stops/wipes
	// remote certs, AND deletes both temp CF A records!
	code, stopResp, _ := b.do(http.MethodPost, "/api/directlab/"+sessID+"/stop", nil, nil)
	if code != http.StatusOK || stopResp["deleted_dns"] != float64(2) {
		t.Fatalf("stop lab failed: %d %+v", code, stopResp)
	}
	cfState.mu.Lock()
	remainingRecs := len(cfState.records)
	cfState.mu.Unlock()
	if remainingRecs != 0 {
		t.Fatalf("expected 0 remaining temporary CF records after stop, got %d", remainingRecs)
	}
	if len(p.store.get().DirectLabs) != 0 {
		t.Fatalf("expected 0 persisted DirectLabs after stop")
	}
	// Verify saved DirectLabHistory contains the archived report and can be deleted cleanly.
	code, listAfter, _ := b.do(http.MethodGet, "/api/directlab", nil, nil)
	hist, _ := listAfter["history"].([]any)
	if code != http.StatusOK || len(hist) != 1 {
		t.Fatalf("expected 1 archived DirectLabReport after stop, got code=%d history=%d", code, len(hist))
	}
	code, _, _ = b.do(http.MethodDelete, "/api/directlab/history/"+sessID, nil, nil)
	if code != http.StatusOK {
		t.Fatalf("DELETE /api/directlab/history/%s failed: %d", sessID, code)
	}
	if len(p.store.get().DirectLabHistory) != 0 {
		t.Fatalf("expected DirectLabHistory empty after delete")
	}
	code, meAfter, _ := b.do(http.MethodGet, "/api/me", nil, nil)
	if code != http.StatusOK || meAfter["directlab_count"] != float64(0) {
		t.Fatalf("GET /api/me after stop directlab_count = %v (code %d), want 0", meAfter["directlab_count"], code)
	}
	if agent.GetDirectLabStatus().Active {
		t.Fatalf("expected remote agent DirectLab inactive after stop")
	}
	respAfter, err := anonClient.Get(ts.URL + "/lab/" + guestToken)
	if err != nil {
		t.Fatal(err)
	}
	respAfter.Body.Close()
	if respAfter.StatusCode != http.StatusNotFound {
		t.Fatalf("stopped guest link must return 404, got %d", respAfter.StatusCode)
	}
}

func TestDirectLabReaperDeletesExpiredDNSAndRefusesExistingOverwrite(t *testing.T) {
	const zoneID = "zone999"
	const zoneName = "example.com"
	_, cfState := startMockCFServer(t, zoneID, zoneName)

	// Pre-populate a user's existing production DNS record and ensure ensureLabCFRecord refuses overwriting it.
	cfState.mu.Lock()
	cfState.records["prod_1"] = cfRecordView{
		ID: "prod_1", ZoneID: zoneID, Type: "A", Name: "www.example.com", Content: "1.2.3.4", Proxied: true,
	}
	cfState.records["temp_1"] = cfRecordView{
		ID: "temp_1", ZoneID: zoneID, Type: "A", Name: "old-lab.example.com", Content: "5.6.7.8", Proxied: false,
	}
	cfState.mu.Unlock()

	if _, err := ensureLabCFRecord(context.Background(), "tok", "cf1", zoneID, "www.example.com", "9.9.9.9", false); err == nil {
		t.Fatalf("expected error when attempting to overwrite existing Cloudflare record")
	}

	// Verify background expiry reaper deletes expired temp CF DNS record cleanly.
	p := newTestPanel(t)
	sealedCF, _ := p.store.seal("cf_token_test_9999999999")
	_ = p.store.update(func(st *State) error {
		st.CFAccounts = append(st.CFAccounts, CFAccount{ID: "cf1", Name: "CF", TokenEnc: sealedCF})
		st.DirectLabs = append(st.DirectLabs, DirectLabSession{
			ID:         "lab_expired",
			GuestToken: "expired_tok",
			ServerID:   "this",
			ServerName: "Local",
			StartedAt:  time.Now().Add(-2 * time.Hour),
			ExpiresAt:  time.Now().Add(-1 * time.Minute),
			CFRecords: []cfLabRecordRef{
				{AccountID: "cf1", ZoneID: zoneID, RecordID: "temp_1", Name: "old-lab.example.com", CreatedByLab: true},
				{AccountID: "cf1", ZoneID: zoneID, RecordID: "prod_1", Name: "www.example.com", CreatedByLab: false},
			},
		})
		return nil
	})

	p.reapExpiredDirectLabs()

	if len(p.store.get().DirectLabs) != 0 {
		t.Fatalf("expected expired session removed by reaper")
	}
	cfState.mu.Lock()
	_, tempStillThere := cfState.records["temp_1"]
	_, prodStillThere := cfState.records["prod_1"]
	cfState.mu.Unlock()
	if tempStillThere {
		t.Fatalf("expected expired temp_1 CF record to be deleted by reaper")
	}
	if !prodStillThere {
		t.Fatalf("pre-existing prod_1 CF record (CreatedByLab=false) must NEVER be deleted!")
	}

	// Verify transient Cloudflare outage during Stop keeps a hidden CleanupPending
	// tombstone and deletes the record cleanly on the next reaper retry.
	cfState.mu.Lock()
	cfState.records["temp_retry"] = cfRecordView{
		ID: "temp_retry", ZoneID: zoneID, Type: "A", Name: "retry-lab.example.com", Content: "5.6.7.8", Proxied: false,
	}
	cfState.failDelete = true
	cfState.mu.Unlock()

	_ = p.store.update(func(st *State) error {
		st.DirectLabs = append(st.DirectLabs, DirectLabSession{
			ID:         "lab_retry",
			GuestToken: "retry_tok",
			ServerID:   "this",
			ServerName: "Local",
			StartedAt:  time.Now().Add(-time.Hour),
			ExpiresAt:  time.Now().Add(-time.Minute),
			CFRecords: []cfLabRecordRef{
				{AccountID: "cf1", ZoneID: zoneID, RecordID: "temp_retry", Name: "retry-lab.example.com", CreatedByLab: true},
			},
		})
		return nil
	})

	p.reapExpiredDirectLabs()
	labsAfterFail := p.store.get().DirectLabs
	if len(labsAfterFail) != 1 || !labsAfterFail[0].CleanupPending {
		t.Fatalf("expected failed CF delete retained as hidden CleanupPending tombstone, got %+v", labsAfterFail)
	}
	if _, visible := p.findDirectLabByToken("retry_tok"); visible {
		t.Fatalf("CleanupPending session must not be reachable via guest token")
	}

	cfState.mu.Lock()
	cfState.failDelete = false
	cfState.mu.Unlock()

	p.reapExpiredDirectLabs()
	if len(p.store.get().DirectLabs) != 0 {
		t.Fatalf("expected CleanupPending tombstone removed once CF delete succeeded")
	}
	cfState.mu.Lock()
	_, retryStillThere := cfState.records["temp_retry"]
	cfState.mu.Unlock()
	if retryStillThere {
		t.Fatalf("expected temp_retry CF record deleted on reaper retry")
	}
}
