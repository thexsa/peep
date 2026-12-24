package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"
)

// mockACMEServer is a full in-process RFC 8555 + RFC 9773 ACME v2 test CA.
type mockACMEServer struct {
	server *httptest.Server

	rootCert   *x509.Certificate
	rootKey    *ecdsa.PrivateKey
	interCert  *x509.Certificate
	interKey   *ecdsa.PrivateKey
	caBundle   string
	altRoot    *x509.Certificate
	altInter   *x509.Certificate
	altInterK  *ecdsa.PrivateKey

	mu                sync.Mutex
	nextSerial        int64
	requireEAB        bool
	expectedEABKID    string
	expectedEABHMAC   []byte
	advertiseARI      bool
	omitIntermediate  bool
	certLifetime      time.Duration
	http01TargetAddr  string
	alpn01TargetAddr  string
	webrootDir        string
	dnsRecords        map[string][]string // fqdn -> values
	accounts          map[string]*mockAccount
	orders            map[string]*mockOrder
	authzs            map[string]*mockAuthz
	certs             map[string][]*x509.Certificate
	altCerts          map[string][]*x509.Certificate
	ariOverrides      map[string]ARIResponse
	revokedSerials    map[string]bool
}

type mockAccount struct {
	ID         string
	Thumbprint string
	Contact    []string
}

type mockOrder struct {
	ID          string
	AccountID   string
	Status      string
	Identifiers []xacme.AuthzID
	AuthzIDs    []string
	CertID      string
}

type mockAuthz struct {
	ID         string
	OrderID    string
	AccountID  string
	Identifier xacme.AuthzID
	Status     string
	Challenges []*mockChallenge
}

type mockChallenge struct {
	ID     string
	Authz  *mockAuthz
	Type   string
	Token  string
	Status string
}

func newMockACMEServer(t *testing.T) *mockACMEServer {
	t.Helper()

	m := &mockACMEServer{
		nextSerial:   1000,
		advertiseARI: true,
		certLifetime: 90 * 24 * time.Hour,
		dnsRecords:   make(map[string][]string),
		accounts:     make(map[string]*mockAccount),
		orders:       make(map[string]*mockOrder),
		authzs:       make(map[string]*mockAuthz),
		certs:        make(map[string][]*x509.Certificate),
		altCerts:     make(map[string][]*x509.Certificate),
		ariOverrides: make(map[string]ARIResponse),
		revokedSerials: make(map[string]bool),
	}

	// Primary Root CA -> Intermediate CA
	m.rootKey, m.rootCert = generateTestCA(t, "Mock ACME Root CA", nil, nil, 1)
	m.interKey, m.interCert = generateTestCA(t, "Mock ACME Intermediate CA", m.rootCert, m.rootKey, 2)

	// Alternate Root CA -> Alternate Intermediate CA (for PreferredChain testing)
	altRootKey, altRootCert := generateTestCA(t, "Mock ACME Alt Root CA", nil, nil, 3)
	m.altRoot = altRootCert
	m.altInterK, m.altInter = generateTestCA(t, "Mock ACME Alt Intermediate CA", altRootCert, altRootKey, 4)

	// Write combined CA bundle containing both primary and alternate roots
	bundlePath := filepath.Join(t.TempDir(), "mock-ca-bundle.pem")
	var bundlePEM []byte
	bundlePEM = append(bundlePEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.rootCert.Raw})...)
	bundlePEM = append(bundlePEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.altRoot.Raw})...)
	if err := os.WriteFile(bundlePath, bundlePEM, 0644); err != nil {
		t.Fatalf("write mock CA bundle: %v", err)
	}
	m.caBundle = bundlePath

	// Server TLS certificate signed by Primary Intermediate CA for 127.0.0.1 / localhost
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate mock server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, m.interCert, &srvKey.PublicKey, m.interKey)
	if err != nil {
		t.Fatalf("sign mock ACME server cert: %v", err)
	}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(m.handleHTTP))
	ts.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvDER, m.interCert.Raw},
			PrivateKey:  srvKey,
		}},
	}
	ts.StartTLS()
	m.server = ts
	t.Cleanup(func() { ts.Close() })
	return m
}

func generateTestCA(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, serial int64) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key %s: %v", cn, err)
	}
	ski := sha256.Sum256(elliptic.Marshal(key.Curve, key.X, key.Y))
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"peep test PKI"}},
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          ski[:20],
	}
	signerCert := tmpl
	signerKey := key
	if parent != nil && parentKey != nil {
		signerCert = parent
		signerKey = parentKey
		tmpl.AuthorityKeyId = parent.SubjectKeyId
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("create CA cert %s: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert %s: %v", cn, err)
	}
	return key, cert
}

func (m *mockACMEServer) DirectoryURL() string {
	return m.server.URL + "/directory"
}

func (m *mockACMEServer) SetHTTP01Addr(addr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.http01TargetAddr = addr
}

func (m *mockACMEServer) SetALPN01Addr(addr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.alpn01TargetAddr = addr
}

func (m *mockACMEServer) SetARIWindow(certID string, start, end time.Time, explanationURL string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ariOverrides[certID] = ARIResponse{
		SuggestedWindow: ARIWindow{Start: start.UTC(), End: end.UTC()},
		ExplanationURL:  explanationURL,
	}
}

func (m *mockACMEServer) PresentDNS(fqdn, value string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := strings.ToLower(strings.TrimSuffix(fqdn, ".")) + "."
	m.dnsRecords[key] = append(m.dnsRecords[key], value)
}

func (m *mockACMEServer) CleanUpDNS(fqdn, value string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := strings.ToLower(strings.TrimSuffix(fqdn, ".")) + "."
	var kept []string
	for _, v := range m.dnsRecords[key] {
		if v != value {
			kept = append(kept, v)
		}
	}
	if len(kept) == 0 {
		delete(m.dnsRecords, key)
	} else {
		m.dnsRecords[key] = kept
	}
}

func (m *mockACMEServer) IsRevoked(serial string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revokedSerials[serial]
}

func (m *mockACMEServer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", randomToken(24))
	path := r.URL.Path

	switch {
	case path == "/directory":
		m.handleDirectory(w, r)
	case path == "/new-nonce":
		w.WriteHeader(http.StatusOK)
	case path == "/new-account":
		m.handleNewAccount(w, r)
	case path == "/new-order":
		m.handleNewOrder(w, r)
	case strings.HasPrefix(path, "/acct/"):
		m.handleAccount(w, r)
	case strings.HasPrefix(path, "/authz/"):
		m.handleAuthz(w, r)
	case strings.HasPrefix(path, "/chal/"):
		m.handleChallenge(w, r)
	case strings.HasPrefix(path, "/order/"):
		m.handleOrder(w, r)
	case strings.HasPrefix(path, "/finalize/"):
		m.handleFinalize(w, r)
	case strings.HasPrefix(path, "/cert/"):
		m.handleCert(w, r)
	case path == "/revoke-cert":
		m.handleRevoke(w, r)
	case strings.HasPrefix(path, "/ari/"):
		m.handleARI(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (m *mockACMEServer) handleDirectory(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	ari := m.advertiseARI
	eab := m.requireEAB
	m.mu.Unlock()

	dir := map[string]any{
		"newNonce":   m.server.URL + "/new-nonce",
		"newAccount": m.server.URL + "/new-account",
		"newOrder":   m.server.URL + "/new-order",
		"revokeCert": m.server.URL + "/revoke-cert",
		"meta": map[string]any{
			"termsOfService":          m.server.URL + "/tos",
			"website":                 "https://peep.test",
			"externalAccountRequired": eab,
		},
	}
	if ari {
		dir["renewalInfo"] = m.server.URL + "/ari"
	}
	writeJSON(w, http.StatusOK, dir)
}

type jwsEnvelope struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type jwsProtected struct {
	Alg   string          `json:"alg"`
	Nonce string          `json:"nonce"`
	URL   string          `json:"url"`
	KID   string          `json:"kid"`
	JWK   json.RawMessage `json:"jwk"`
}

func parseJWSRequest(r *http.Request) (*jwsProtected, []byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	var env jwsEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, nil, err
	}
	protBytes, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		return nil, nil, err
	}
	var prot jwsProtected
	if err := json.Unmarshal(protBytes, &prot); err != nil {
		return nil, nil, err
	}
	var payload []byte
	if env.Payload != "" {
		payload, err = base64.RawURLEncoding.DecodeString(env.Payload)
		if err != nil {
			return nil, nil, err
		}
	}
	return &prot, payload, nil
}

func computeJWKThumbprint(rawJWK json.RawMessage) (string, error) {
	var fields map[string]any
	if err := json.Unmarshal(rawJWK, &fields); err != nil {
		return "", err
	}
	kty, _ := fields["kty"].(string)
	var canonical string
	switch kty {
	case "EC":
		canonical = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, fields["crv"], fields["x"], fields["y"])
	case "RSA":
		canonical = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, fields["e"], fields["n"])
	default:
		return "", fmt.Errorf("unsupported JWK kty %q", kty)
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func (m *mockACMEServer) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	prot, payload, err := parseJWSRequest(r)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
		return
	}
	thumb, err := computeJWKThumbprint(prot.JWK)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badPublicKey", err.Error())
		return
	}

	var req struct {
		Contact                []string     `json:"contact"`
		TermsOfServiceAgreed   bool         `json:"termsOfServiceAgreed"`
		OnlyReturnExisting     bool         `json:"onlyReturnExisting"`
		ExternalAccountBinding *jwsEnvelope `json:"externalAccountBinding"`
	}
	_ = json.Unmarshal(payload, &req)

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, acct := range m.accounts {
		if acct.Thumbprint == thumb {
			w.Header().Set("Location", m.server.URL+"/acct/"+acct.ID)
			writeJSON(w, http.StatusOK, map[string]any{
				"status":  "valid",
				"contact": acct.Contact,
			})
			return
		}
	}

	if req.OnlyReturnExisting {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:accountDoesNotExist", "account not found")
		return
	}

	if m.requireEAB {
		if req.ExternalAccountBinding == nil {
			writeACMEError(w, http.StatusForbidden, "urn:ietf:params:acme:error:externalAccountRequired", "EAB required")
			return
		}
		if err := m.verifyEAB(req.ExternalAccountBinding); err != nil {
			writeACMEError(w, http.StatusForbidden, "urn:ietf:params:acme:error:unauthorized", err.Error())
			return
		}
	}

	id := fmt.Sprintf("acct-%d", len(m.accounts)+1)
	acct := &mockAccount{
		ID:         id,
		Thumbprint: thumb,
		Contact:    req.Contact,
	}
	m.accounts[id] = acct
	w.Header().Set("Location", m.server.URL+"/acct/"+id)
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":  "valid",
		"contact": acct.Contact,
	})
}

func (m *mockACMEServer) verifyEAB(eab *jwsEnvelope) error {
	protRaw, err := base64.RawURLEncoding.DecodeString(eab.Protected)
	if err != nil {
		return err
	}
	var eabProt struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(protRaw, &eabProt); err != nil {
		return err
	}
	if eabProt.KID != m.expectedEABKID {
		return fmt.Errorf("unexpected EAB KID %q", eabProt.KID)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(eab.Signature)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, m.expectedEABHMAC)
	mac.Write([]byte(eab.Protected + "." + eab.Payload))
	if !hmac.Equal(mac.Sum(nil), sigBytes) {
		return fmt.Errorf("invalid EAB HMAC signature")
	}
	return nil
}

func (m *mockACMEServer) handleAccount(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/acct/")
	m.mu.Lock()
	acct, ok := m.accounts[id]
	m.mu.Unlock()
	if !ok {
		writeACMEError(w, http.StatusNotFound, "urn:ietf:params:acme:error:accountDoesNotExist", "unknown account")
		return
	}
	w.Header().Set("Location", m.server.URL+"/acct/"+acct.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "valid",
		"contact": acct.Contact,
	})
}

func (m *mockACMEServer) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	prot, payload, err := parseJWSRequest(r)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
		return
	}
	acctID := strings.TrimPrefix(prot.KID, m.server.URL+"/acct/")

	var req struct {
		Identifiers []xacme.AuthzID `json:"identifiers"`
	}
	if err := json.Unmarshal(payload, &req); err != nil || len(req.Identifiers) == 0 {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "missing identifiers")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	orderID := fmt.Sprintf("ord-%d", len(m.orders)+1)
	order := &mockOrder{
		ID:          orderID,
		AccountID:   acctID,
		Status:      "pending",
		Identifiers: req.Identifiers,
	}

	var authzURLs []string
	for _, ident := range req.Identifiers {
		authzID := fmt.Sprintf("authz-%d", len(m.authzs)+1)
		isWildcard := strings.HasPrefix(ident.Value, "*.")
		cleanVal := strings.TrimPrefix(ident.Value, "*.")
		az := &mockAuthz{
			ID:         authzID,
			OrderID:    orderID,
			AccountID:  acctID,
			Identifier: xacme.AuthzID{Type: ident.Type, Value: cleanVal},
			Status:     "pending",
		}
		if !isWildcard {
			az.Challenges = append(az.Challenges,
				&mockChallenge{ID: authzID + "-http", Authz: az, Type: "http-01", Token: randomToken(32), Status: "pending"},
				&mockChallenge{ID: authzID + "-alpn", Authz: az, Type: "tls-alpn-01", Token: randomToken(32), Status: "pending"},
			)
		}
		az.Challenges = append(az.Challenges,
			&mockChallenge{ID: authzID + "-dns", Authz: az, Type: "dns-01", Token: randomToken(32), Status: "pending"},
		)
		m.authzs[authzID] = az
		order.AuthzIDs = append(order.AuthzIDs, authzID)
		authzURLs = append(authzURLs, m.server.URL+"/authz/"+authzID)
	}
	m.orders[orderID] = order

	w.Header().Set("Location", m.server.URL+"/order/"+orderID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":         order.Status,
		"expires":        time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"identifiers":    order.Identifiers,
		"authorizations": authzURLs,
		"finalize":       m.server.URL + "/finalize/" + orderID,
	})
}

func (m *mockACMEServer) handleAuthz(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/authz/")
	m.mu.Lock()
	az, ok := m.authzs[id]
	if !ok {
		m.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	chals := make([]map[string]any, 0, len(az.Challenges))
	for _, c := range az.Challenges {
		chals = append(chals, map[string]any{
			"type":   c.Type,
			"url":    m.server.URL + "/chal/" + c.ID,
			"token":  c.Token,
			"status": c.Status,
		})
	}
	resp := map[string]any{
		"status":     az.Status,
		"identifier": az.Identifier,
		"challenges": chals,
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (m *mockACMEServer) handleChallenge(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/chal/")
	m.mu.Lock()
	var target *mockChallenge
	for _, az := range m.authzs {
		for _, c := range az.Challenges {
			if c.ID == id {
				target = c
				break
			}
		}
	}
	if target == nil {
		m.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	acct := m.accounts[target.Authz.AccountID]
	httpAddr := m.http01TargetAddr
	alpnAddr := m.alpn01TargetAddr
	webroot := m.webrootDir
	m.mu.Unlock()

	keyAuth := target.Token + "." + acct.Thumbprint
	var validErr error
	switch target.Type {
	case "http-01":
		if webroot != "" {
			data, err := os.ReadFile(filepath.Join(webroot, ".well-known", "acme-challenge", target.Token))
			if err != nil {
				validErr = err
			} else if strings.TrimSpace(string(data)) != keyAuth {
				validErr = fmt.Errorf("webroot keyAuth mismatch")
			}
		} else if httpAddr != "" {
			resp, err := http.Get("http://" + httpAddr + "/.well-known/acme-challenge/" + target.Token)
			if err != nil {
				validErr = err
			} else {
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != keyAuth {
					validErr = fmt.Errorf("http-01 validation mismatch: status=%d", resp.StatusCode)
				}
			}
		}
	case "tls-alpn-01":
		if alpnAddr != "" {
			validErr = verifyMockTLSALPN01(alpnAddr, target.Authz.Identifier.Value, keyAuth)
		}
	case "dns-01":
		sum := sha256.Sum256([]byte(keyAuth))
		expectedTXT := base64.RawURLEncoding.EncodeToString(sum[:])
		fqdn := "_acme-challenge." + strings.ToLower(target.Authz.Identifier.Value) + "."
		m.mu.Lock()
		vals := m.dnsRecords[fqdn]
		found := false
		for _, v := range vals {
			if v == expectedTXT {
				found = true
				break
			}
		}
		m.mu.Unlock()
		if !found {
			validErr = fmt.Errorf("dns-01 TXT record not found at %s", fqdn)
		}
	}

	m.mu.Lock()
	if validErr == nil {
		target.Status = "valid"
		target.Authz.Status = "valid"
		order := m.orders[target.Authz.OrderID]
		if order != nil {
			allValid := true
			for _, azID := range order.AuthzIDs {
				if m.authzs[azID].Status != "valid" {
					allValid = false
					break
				}
			}
			if allValid {
				order.Status = "ready"
			}
		}
	} else {
		target.Status = "invalid"
		target.Authz.Status = "invalid"
	}
	status := target.Status
	tok := target.Token
	typ := target.Type
	m.mu.Unlock()

	if validErr != nil {
		writeACMEError(w, http.StatusForbidden, "urn:ietf:params:acme:error:unauthorized", validErr.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"type":   typ,
		"url":    m.server.URL + "/chal/" + id,
		"token":  tok,
		"status": status,
	})
}

func verifyMockTLSALPN01(addr, domain, keyAuth string) error {
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         domain,
		NextProtos:         []string{xacme.ALPNProto},
	})
	if err != nil {
		return fmt.Errorf("TLS-ALPN-01 dial %s: %w", addr, err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if state.NegotiatedProtocol != xacme.ALPNProto {
		return fmt.Errorf("expected ALPN %q, got %q", xacme.ALPNProto, state.NegotiatedProtocol)
	}
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("no TLS-ALPN-01 challenge cert presented")
	}
	wantHash := sha256.Sum256([]byte(keyAuth))
	acmeExtOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}
	for _, ext := range state.PeerCertificates[0].Extensions {
		if ext.Id.Equal(acmeExtOID) {
			var octets []byte
			if _, err := asn1.Unmarshal(ext.Value, &octets); err == nil && len(octets) == len(wantHash) {
				match := true
				for i := range octets {
					if octets[i] != wantHash[i] {
						match = false
						break
					}
				}
				if match {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("TLS-ALPN-01 certificate missing valid acmeIdentifier digest")
}

func (m *mockACMEServer) handleOrder(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/order/")
	m.mu.Lock()
	order, ok := m.orders[id]
	if !ok {
		m.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	var authzURLs []string
	for _, azID := range order.AuthzIDs {
		authzURLs = append(authzURLs, m.server.URL+"/authz/"+azID)
	}
	resp := map[string]any{
		"status":         order.Status,
		"expires":        time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"identifiers":    order.Identifiers,
		"authorizations": authzURLs,
		"finalize":       m.server.URL + "/finalize/" + order.ID,
	}
	if order.CertID != "" {
		resp["certificate"] = m.server.URL + "/cert/" + order.CertID
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (m *mockACMEServer) handleFinalize(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/finalize/")
	_, payload, err := parseJWSRequest(r)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
		return
	}
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", err.Error())
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "invalid CSR")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	order, ok := m.orders[id]
	if !ok {
		http.NotFound(w, r)
		return
	}

	m.nextSerial++
	serial := big.NewInt(m.nextSerial)
	now := time.Now()
	leafTmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        csr.Subject,
		DNSNames:       csr.DNSNames,
		IPAddresses:    csr.IPAddresses,
		NotBefore:      now.Add(-5 * time.Minute),
		NotAfter:       now.Add(m.certLifetime),
		KeyUsage:       x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		AuthorityKeyId: m.interCert.SubjectKeyId,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, m.interCert, csr.PublicKey, m.interKey)
	if err != nil {
		writeACMEError(w, http.StatusInternalServerError, "urn:ietf:params:acme:error:serverInternal", err.Error())
		return
	}
	leafCert, _ := x509.ParseCertificate(leafDER)

	// Also sign an alternate chain leaf under Alt Intermediate CA
	altLeafTmpl := *leafTmpl
	altLeafTmpl.AuthorityKeyId = m.altInter.SubjectKeyId
	altLeafDER, _ := x509.CreateCertificate(rand.Reader, &altLeafTmpl, m.altInter, csr.PublicKey, m.altInterK)
	altLeafCert, _ := x509.ParseCertificate(altLeafDER)

	certID := fmt.Sprintf("cert-%d", m.nextSerial)
	if m.omitIntermediate {
		m.certs[certID] = []*x509.Certificate{leafCert}
	} else {
		m.certs[certID] = []*x509.Certificate{leafCert, m.interCert}
	}
	m.altCerts[certID] = []*x509.Certificate{altLeafCert, m.altInter}

	order.Status = "valid"
	order.CertID = certID

	var authzURLs []string
	for _, azID := range order.AuthzIDs {
		authzURLs = append(authzURLs, m.server.URL+"/authz/"+azID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         order.Status,
		"identifiers":    order.Identifiers,
		"authorizations": authzURLs,
		"finalize":       m.server.URL + "/finalize/" + order.ID,
		"certificate":    m.server.URL + "/cert/" + certID,
	})
}

func (m *mockACMEServer) handleCert(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/cert/")
	isAlt := strings.HasSuffix(rest, "/alt")
	certID := strings.TrimSuffix(rest, "/alt")

	m.mu.Lock()
	var chain []*x509.Certificate
	if isAlt {
		chain = m.altCerts[certID]
	} else {
		chain = m.certs[certID]
	}
	m.mu.Unlock()

	if len(chain) == 0 {
		http.NotFound(w, r)
		return
	}
	if !isAlt {
		w.Header().Add("Link", fmt.Sprintf(`<%s/cert/%s/alt>;rel="alternate"`, m.server.URL, certID))
	}
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	for _, c := range chain {
		_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
}

func (m *mockACMEServer) handleRevoke(w http.ResponseWriter, r *http.Request) {
	_, payload, err := parseJWSRequest(r)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
		return
	}
	var req struct {
		Certificate string `json:"certificate"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
		return
	}
	der, err := base64.RawURLEncoding.DecodeString(req.Certificate)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
		return
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", err.Error())
		return
	}
	m.mu.Lock()
	m.revokedSerials[formatCertSerial(cert)] = true
	m.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (m *mockACMEServer) handleARI(w http.ResponseWriter, r *http.Request) {
	certID := strings.TrimPrefix(r.URL.Path, "/ari/")
	m.mu.Lock()
	override, hasOverride := m.ariOverrides[certID]
	m.mu.Unlock()

	if !hasOverride {
		override = ARIResponse{
			SuggestedWindow: ARIWindow{
				Start: time.Now().Add(60 * 24 * time.Hour).UTC(),
				End:   time.Now().Add(62 * 24 * time.Hour).UTC(),
			},
		}
	}
	w.Header().Set("Retry-After", "21600")
	writeJSON(w, http.StatusOK, map[string]any{
		"suggestedWindow": map[string]string{
			"start": override.SuggestedWindow.Start.UTC().Format(time.RFC3339),
			"end":   override.SuggestedWindow.End.UTC().Format(time.RFC3339),
		},
		"explanationURL": override.ExplanationURL,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeACMEError(w http.ResponseWriter, status int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   typ,
		"detail": detail,
	})
}

func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	s := base64.RawURLEncoding.EncodeToString(b)
	if len(s) > n {
		return s[:n]
	}
	return s
}

// reloadableTLSServer simulates a real production service (nginx/envoy/haproxy)
// whose TLS certificate can be reloaded on demand or frozen to simulate reload failures.
type reloadableTLSServer struct {
	ln     net.Listener
	mu     sync.RWMutex
	cert   tls.Certificate
	frozen bool
}

func startReloadableTLSServer(t *testing.T, initialCert tls.Certificate) *reloadableTLSServer {
	t.Helper()
	s := &reloadableTLSServer{cert: initialCert}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen reloadable TLS server: %v", err)
	}
	s.ln = ln

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			s.mu.RLock()
			c := s.cert
			s.mu.RUnlock()
			return &c, nil
		},
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				tc := tls.Server(c, tlsCfg)
				_ = tc.Handshake()
			}(conn)
		}
	}()

	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *reloadableTLSServer) Addr() string { return s.ln.Addr().String() }

func (s *reloadableTLSServer) ReloadFromFiles(certPath, keyPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.frozen {
		return nil // simulate broken/ignored reload
	}
	loaded, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	s.cert = loaded
	return nil
}

func (s *reloadableTLSServer) SetFrozen(f bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frozen = f
}

// startReloadTriggerEndpoint starts a local HTTP trigger that calls srv.ReloadFromFiles
// when poked by a PostHook (using curl or a tiny cross-platform command) — OR tests can
// write a watch file polled by a helper goroutine so we never depend on curl existing!
func watchCertReloadFile(t *testing.T, triggerFile, certPath, keyPath string, srv *reloadableTLSServer) {
	t.Helper()
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })

	go func() {
		var lastMod time.Time
		ticker := time.NewTicker(15 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				info, err := os.Stat(triggerFile)
				if err != nil {
					continue
				}
				if info.ModTime().After(lastMod) {
					lastMod = info.ModTime()
					_ = srv.ReloadFromFiles(certPath, keyPath)
				}
			}
		}
	}()
}

// mockDNSProvider implements DNSChallenger backed by mockACMEServer.
type mockDNSProvider struct {
	name         string
	acmeServer   *mockACMEServer
	checkErr     error
	mu           sync.Mutex
	presented    []string
	cleanedUp    []string
}

func (p *mockDNSProvider) Name() string { return p.name }

func (p *mockDNSProvider) Present(_ context.Context, fqdn, value string) error {
	p.mu.Lock()
	p.presented = append(p.presented, fqdn+"="+value)
	p.mu.Unlock()
	p.acmeServer.PresentDNS(fqdn, value)
	return nil
}

func (p *mockDNSProvider) CleanUp(_ context.Context, fqdn, value string) error {
	p.mu.Lock()
	p.cleanedUp = append(p.cleanedUp, fqdn+"="+value)
	p.mu.Unlock()
	p.acmeServer.CleanUpDNS(fqdn, value)
	return nil
}

func (p *mockDNSProvider) CheckConfig(_ context.Context) error {
	return p.checkErr
}

// generateDummySigner helper ensuring crypto.Signer compiles cleanly in test helpers.
var _ crypto.Signer = (*ecdsa.PrivateKey)(nil)
