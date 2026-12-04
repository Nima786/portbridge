package panel

// Ephemeral Let's Encrypt SSL issuance via Cloudflare DNS-01 and temporary
// Cloudflare DNS record lifecycle management for Direct Config Lab sessions.
//
// Using DNS-01 via the user's already-connected Cloudflare API token means:
//  1. Port 80 / 443 do NOT need to be free on the target server to issue SSL.
//  2. Both DNS-only Direct TLS subdomains and Cloudflare-proxied CDN subdomains
//     receive genuine trusted Let's Encrypt SAN certificates in a single order.
//  3. The temporary _acme-challenge TXT record is removed immediately after
//     issuance, and the ephemeral cert/key are never persisted on the panel.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// labACMEDirOverride lets unit tests point DNS-01 issuance at a local mock ACME server.
var labACMEDirOverride string

// labSkipDNSWaitOverride lets unit tests bypass real public 1.1.1.1 TXT lookup.
var labSkipDNSWaitOverride bool

func loadOrMakeLabACMEKey(panelDir string) (*ecdsa.PrivateKey, error) {
	if panelDir != "" {
		p := filepath.Join(panelDir, "lab-acme-account.key")
		if raw, err := os.ReadFile(p); err == nil {
			if blk, _ := pem.Decode(raw); blk != nil {
				if k, kerr := x509.ParseECPrivateKey(blk.Bytes); kerr == nil {
					return k, nil
				}
			}
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		_ = writeFileAtomic(p, pemBytes, 0o600)
		return key, nil
	}
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

type cfLabRecordRef struct {
	AccountID    string `json:"account_id"`
	ZoneID       string `json:"zone_id"`
	RecordID     string `json:"record_id"`
	Name         string `json:"name"`
	Type         string `json:"type"`
	Proxied      bool   `json:"proxied"`
	CreatedByLab bool   `json:"created_by_lab"`
}

func ensureLabCFRecord(ctx context.Context, cfToken, accountID, zoneID, fqdn, ip string, proxied bool) (cfLabRecordRef, error) {
	fqdn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	ip = strings.TrimSpace(ip)
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return cfLabRecordRef{}, fmt.Errorf("server address %q is not a valid IP address for DNS", ip)
	}
	recType := "A"
	if parsed.To4() == nil {
		recType = "AAAA"
	}

	var existing []cfRecordView
	qPath := "/zones/" + url.PathEscape(zoneID) + "/dns_records?name=" + url.QueryEscape(fqdn)
	if err := cfDo(ctx, cfToken, http.MethodGet, qPath, nil, &existing); err != nil {
		return cfLabRecordRef{}, fmt.Errorf("checking existing DNS record for %s: %w", fqdn, err)
	}
	for _, r := range existing {
		if !strings.EqualFold(strings.TrimSuffix(r.Name, "."), fqdn) {
			continue
		}
		if strings.EqualFold(r.Type, recType) && strings.EqualFold(strings.TrimSpace(r.Content), ip) && r.Proxied == proxied {
			// Already exists with identical IP & proxy mode — reuse safely without deleting on stop.
			return cfLabRecordRef{
				AccountID:    accountID,
				ZoneID:       zoneID,
				RecordID:     r.ID,
				Name:         fqdn,
				Type:         recType,
				Proxied:      proxied,
				CreatedByLab: false,
			}, nil
		}
		if r.Type == "A" || r.Type == "AAAA" || r.Type == "CNAME" {
			return cfLabRecordRef{}, fmt.Errorf("%s already exists in Cloudflare (%s -> %s); choose a different temporary subdomain prefix so your existing record is never touched", fqdn, r.Type, r.Content)
		}
	}

	p := proxied
	payload := cfRecordPayload{
		Type:    recType,
		Name:    fqdn,
		Content: ip,
		TTL:     1,
		Proxied: &p,
		Comment: "PortBridge Direct Lab (temporary, auto-deletes on expiry)",
	}
	var created cfRecordView
	postPath := "/zones/" + url.PathEscape(zoneID) + "/dns_records"
	if err := cfDo(ctx, cfToken, http.MethodPost, postPath, payload, &created); err != nil {
		return cfLabRecordRef{}, fmt.Errorf("creating temporary DNS record %s: %w", fqdn, err)
	}
	return cfLabRecordRef{
		AccountID:    accountID,
		ZoneID:       zoneID,
		RecordID:     created.ID,
		Name:         fqdn,
		Type:         recType,
		Proxied:      proxied,
		CreatedByLab: true,
	}, nil
}

func deleteLabCFRecord(ctx context.Context, cfToken, zoneID, recordID string) error {
	if cfToken == "" || zoneID == "" || recordID == "" {
		return nil
	}
	path := "/zones/" + url.PathEscape(zoneID) + "/dns_records/" + url.PathEscape(recordID)
	err := cfDo(ctx, cfToken, http.MethodDelete, path, nil, nil)
	if err != nil && (strings.Contains(strings.ToLower(err.Error()), "not found") || strings.Contains(err.Error(), "81044")) {
		return nil
	}
	return err
}

func waitForCloudflareTXT(ctx context.Context, fqdn, want string) {
	if labSkipDNSWaitOverride {
		return
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(dctx, "udp", "1.1.1.1:53")
		},
	}
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		txts, err := r.LookupTXT(lctx, fqdn)
		cancel()
		if err == nil {
			for _, t := range txts {
				if strings.TrimSpace(t) == want {
					// Small extra settle pause for Let's Encrypt multi-region resolvers.
					select {
					case <-time.After(2 * time.Second):
					case <-ctx.Done():
					}
					return
				}
			}
		}
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return
		}
	}
}

// issueLabCertViaCloudflareDNS01 obtains an ephemeral Let's Encrypt SAN
// certificate covering every domain in domains using Cloudflare DNS-01.
// All temporary _acme-challenge TXT records are deleted before returning, and
// the issued certificate/key are returned solely in memory.
func issueLabCertViaCloudflareDNS01(
	ctx context.Context,
	panelDir, acmeDir, email string,
	cfToken, zoneID string,
	domains []string,
) (certPEM, keyPEM string, err error) {
	var clean []string
	for _, d := range domains {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d != "" && !slices.Contains(clean, d) {
			clean = append(clean, d)
		}
	}
	if len(clean) == 0 {
		return "", "", errors.New("no domains provided for SSL issuance")
	}

	acctKey, err := loadOrMakeLabACMEKey(panelDir)
	if err != nil {
		return "", "", fmt.Errorf("preparing ACME account key: %w", err)
	}
	dirURL := acme.LetsEncryptURL
	if labACMEDirOverride != "" {
		dirURL = labACMEDirOverride
	} else if acmeDir == "staging" {
		dirURL = letsEncryptStaging
	} else if acmeDir != "" {
		dirURL = acmeDir
	}

	client := &acme.Client{
		Key:          acctKey,
		DirectoryURL: dirURL,
	}
	var contact []string
	if strings.TrimSpace(email) != "" {
		contact = []string{"mailto:" + strings.TrimSpace(email)}
	}
	if _, err := client.Register(ctx, &acme.Account{Contact: contact}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return "", "", fmt.Errorf("registering Let's Encrypt ACME account: %w", err)
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(clean...))
	if err != nil {
		return "", "", fmt.Errorf("requesting SSL order from Let's Encrypt: %w", err)
	}

	type pendingChal struct {
		authzURL string
		chal     *acme.Challenge
		txtName  string
		txtVal   string
	}
	var pending []pendingChal
	var createdTXTs []string
	defer func() {
		if len(createdTXTs) == 0 {
			return
		}
		dctx, dcancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer dcancel()
		for _, recID := range createdTXTs {
			_ = deleteLabCFRecord(dctx, cfToken, zoneID, recID)
		}
	}()

	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return "", "", fmt.Errorf("fetching ACME authorization: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var ch *acme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == "dns-01" {
				ch = c
				break
			}
		}
		if ch == nil {
			return "", "", fmt.Errorf("ACME server did not offer dns-01 challenge for %s", authz.Identifier.Value)
		}
		txtVal, err := client.DNS01ChallengeRecord(ch.Token)
		if err != nil {
			return "", "", fmt.Errorf("computing dns-01 token: %w", err)
		}
		txtName := "_acme-challenge." + authz.Identifier.Value
		payload := cfRecordPayload{
			Type:    "TXT",
			Name:    txtName,
			Content: txtVal,
			TTL:     60,
			Comment: "PortBridge Direct Lab ACME DNS-01 (auto-deleted)",
		}
		var created cfRecordView
		postPath := "/zones/" + url.PathEscape(zoneID) + "/dns_records"
		if err := cfDo(ctx, cfToken, http.MethodPost, postPath, payload, &created); err != nil {
			return "", "", fmt.Errorf("creating _acme-challenge TXT record for %s: %w", authz.Identifier.Value, err)
		}
		if created.ID != "" {
			createdTXTs = append(createdTXTs, created.ID)
		}
		pending = append(pending, pendingChal{
			authzURL: authzURL,
			chal:     ch,
			txtName:  txtName,
			txtVal:   txtVal,
		})
	}

	for _, pc := range pending {
		waitForCloudflareTXT(ctx, pc.txtName, pc.txtVal)
	}
	for _, pc := range pending {
		if _, err := client.Accept(ctx, pc.chal); err != nil {
			return "", "", fmt.Errorf("submitting dns-01 challenge for %s: %w", pc.txtName, err)
		}
	}
	for _, pc := range pending {
		if _, err := client.WaitAuthorization(ctx, pc.authzURL); err != nil {
			return "", "", fmt.Errorf("waiting for Let's Encrypt DNS-01 verification: %w", err)
		}
	}

	if _, err := client.WaitOrder(ctx, order.URI); err != nil {
		return "", "", fmt.Errorf("waiting for Let's Encrypt order ready: %w", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: clean[0]},
		DNSNames: clean,
	}, leafKey)
	if err != nil {
		return "", "", fmt.Errorf("creating CSR: %w", err)
	}
	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return "", "", fmt.Errorf("finalizing Let's Encrypt certificate: %w", err)
	}
	if len(derChain) == 0 {
		return "", "", errors.New("Let's Encrypt returned an empty certificate chain")
	}

	var certBuf strings.Builder
	for _, der := range derChain {
		certBuf.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return "", "", err
	}
	keyBuf := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certBuf.String(), string(keyBuf), nil
}
