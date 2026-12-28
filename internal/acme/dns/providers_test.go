package dns

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/thexsa/peep/internal/acme/secrets"
)

func TestSupportedProvidersAndManual(t *testing.T) {
	list := SupportedProviders()
	want := []string{"infoblox", "rfc2136", "msdns", "cloudflare", "route53", "digitalocean", "gcloud", "hook", "manual"}
	if len(list) != len(want) {
		t.Fatalf("SupportedProviders() len = %d, want %d", len(list), len(want))
	}
	for i, name := range want {
		if list[i] != name {
			t.Fatalf("SupportedProviders()[%d] = %q, want %q", i, list[i], name)
		}
	}

	if _, err := NewProvider(ProviderConfig{Provider: "nonexistent"}, nil); err == nil {
		t.Fatal("expected error for unsupported provider")
	}

	var buf bytes.Buffer
	m := newManualProvider(ProviderConfig{TTL: 120}, &buf)
	if m.Name() != "manual" {
		t.Fatalf("manual.Name() = %q", m.Name())
	}
	if err := m.CheckConfig(context.Background()); err != nil {
		t.Fatalf("manual.CheckConfig failed: %v", err)
	}
	if err := m.Present(context.Background(), "_acme-challenge.example.com.", "abc123_XYZ"); err != nil {
		t.Fatalf("manual.Present failed: %v", err)
	}
	if !strings.Contains(buf.String(), "_acme-challenge.example.com") || !strings.Contains(buf.String(), "abc123_XYZ") {
		t.Fatalf("unexpected manual output: %s", buf.String())
	}
	if err := m.CleanUp(context.Background(), "_acme-challenge.example.com.", "abc123_XYZ"); err != nil {
		t.Fatalf("manual.CleanUp failed: %v", err)
	}
}

func TestInfobloxProvider_WithVaultCredsAndCustomCA(t *testing.T) {
	const (
		ibxUser = "acme-wapi-user"
		ibxPass = "InfobloxSuperSecret99!"
	)

	// Mock Vault server holding Infoblox credentials
	vaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/secret/data/dns/infoblox" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data":     map[string]any{"username": ibxUser, "password": ibxPass},
					"metadata": map[string]any{"version": 1},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer vaultSrv.Close()

	var mu sync.Mutex
	records := map[string]map[string]string{} // _ref -> {name, text, view}
	var createdCount, deletedCount int

	// Mock Infoblox WAPI TLS server
	ibxSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != ibxUser || p != ibxPass {
			http.Error(w, `{"Error":"AdmConProtoError","text":"Authentication failed"}`, http.StatusUnauthorized)
			return
		}

		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/wapi/v2.12/record:txt":
			if r.URL.Query().Get("_max_results") == "1" {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			qName := r.URL.Query().Get("name")
			qText := r.URL.Query().Get("text")
			qView := r.URL.Query().Get("view")
			var matched []map[string]string
			for ref, rec := range records {
				if rec["name"] == qName && rec["text"] == qText && rec["view"] == qView {
					matched = append(matched, map[string]string{"_ref": ref})
				}
			}
			_ = json.NewEncoder(w).Encode(matched)

		case r.Method == http.MethodPost && r.URL.Path == "/wapi/v2.12/record:txt":
			var body struct {
				Name   string `json:"name"`
				Text   string `json:"text"`
				View   string `json:"view"`
				TTL    int    `json:"ttl"`
				UseTTL bool   `json:"use_ttl"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, `{"text":"invalid json"}`, http.StatusBadRequest)
				return
			}
			if body.View != "external" || !body.UseTTL || body.TTL != 90 {
				http.Error(w, `{"text":"unexpected view or ttl"}`, http.StatusBadRequest)
				return
			}
			createdCount++
			ref := fmt.Sprintf("record:txt/ZG5zLnR4dF9yZWNvcmQ$%d:%s/%s", createdCount, body.Name, body.View)
			records[ref] = map[string]string{"name": body.Name, "text": body.Text, "view": body.View}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(ref)

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/wapi/v2.12/record:txt/"):
			ref := strings.TrimPrefix(r.URL.Path, "/wapi/v2.12/")
			if _, exists := records[ref]; !exists {
				http.NotFound(w, r)
				return
			}
			delete(records, ref)
			deletedCount++
			_ = json.NewEncoder(w).Encode(ref)

		default:
			http.NotFound(w, r)
		}
	}))
	defer ibxSrv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ibxSrv.Certificate().Raw})
	caFile := filepath.Join(t.TempDir(), "ibx-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write ca bundle: %v", err)
	}

	res, err := secrets.NewResolver(secrets.VaultConfig{
		Addr:  vaultSrv.URL,
		Auth:  "token",
		Token: "hvs.mock",
	})
	if err != nil {
		t.Fatalf("NewResolver failed: %v", err)
	}

	prov, err := NewProvider(ProviderConfig{
		Provider:   "infoblox",
		Host:       ibxSrv.URL,
		APIVersion: "v2.12",
		View:       "external",
		Username:   "vault://secret/data/dns/infoblox#username",
		Password:   "vault://secret/data/dns/infoblox#password",
		CABundle:   caFile,
		TTL:        90,
	}, res)
	if err != nil {
		t.Fatalf("NewProvider(infoblox) failed: %v", err)
	}

	ctx := context.Background()
	if err := prov.CheckConfig(ctx); err != nil {
		t.Fatalf("infoblox CheckConfig failed: %v", err)
	}
	if err := prov.Present(ctx, "_acme-challenge.api.corp.example.", "challenge-val-123"); err != nil {
		t.Fatalf("infoblox Present failed: %v", err)
	}
	if err := prov.CleanUp(ctx, "_acme-challenge.api.corp.example.", "challenge-val-123"); err != nil {
		t.Fatalf("infoblox CleanUp failed: %v", err)
	}

	mu.Lock()
	if createdCount != 1 || deletedCount != 1 || len(records) != 0 {
		t.Fatalf("unexpected infoblox state: created=%d deleted=%d remaining=%d", createdCount, deletedCount, len(records))
	}
	mu.Unlock()

	// Verify failed auth never leaks password
	badProv, _ := NewProvider(ProviderConfig{
		Provider: "infoblox",
		Host:     ibxSrv.URL,
		Username: ibxUser,
		Password: "WrongPasswordNeverLeakMe",
		CABundle: caFile,
	}, res)
	err = badProv.CheckConfig(ctx)
	if err == nil {
		t.Fatal("expected 401 error for wrong Infoblox password")
	}
	if strings.Contains(err.Error(), "WrongPasswordNeverLeakMe") {
		t.Fatalf("Infoblox error leaked password: %v", err)
	}
}

func TestRFC2136Provider_WithVaultInMemorySecret(t *testing.T) {
	dnsSrv := startMockDNSServer(t)
	rawKey := []byte("super-secret-tsig-key-32-bytes!!")
	b64Key := base64.StdEncoding.EncodeToString(rawKey)

	dnsSrv.mu.Lock()
	dnsSrv.requireTSIG = true
	dnsSrv.tsigKeyName = "peep-acme.corp.example."
	dnsSrv.tsigKeyBytes = rawKey
	dnsSrv.soaZones["corp.example."] = true
	dnsSrv.mu.Unlock()

	vaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{
					"key_name": "peep-acme.corp.example.",
					"secret":   b64Key,
				},
				"metadata": map[string]any{"version": 1},
			},
		})
	}))
	defer vaultSrv.Close()

	res, err := secrets.NewResolver(secrets.VaultConfig{
		Addr:  vaultSrv.URL,
		Auth:  "token",
		Token: "hvs.tsig-test",
	})
	if err != nil {
		t.Fatalf("NewResolver failed: %v", err)
	}

	prov, err := NewProvider(ProviderConfig{
		Provider:      "rfc2136",
		Host:          dnsSrv.addr,
		TSIGKeyName:   "vault://secret/data/dns/tsig#key_name",
		TSIGSecret:    "vault://secret/data/dns/tsig#secret",
		TSIGAlgorithm: "hmac-sha256",
		TTL:           60,
	}, res)
	if err != nil {
		t.Fatalf("NewProvider(rfc2136) failed: %v", err)
	}

	ctx := context.Background()
	if err := prov.CheckConfig(ctx); err != nil {
		t.Fatalf("rfc2136 CheckConfig failed: %v", err)
	}
	// Zone omitted; auto-discovered via SOA.
	if err := prov.Present(ctx, "_acme-challenge.app.corp.example.", "tsig-digest-xyz"); err != nil {
		t.Fatalf("rfc2136 Present failed: %v", err)
	}
	vals, err := LookupTXT(ctx, "_acme-challenge.app.corp.example.", []string{dnsSrv.addr})
	if err != nil || len(vals) != 1 || vals[0] != "tsig-digest-xyz" {
		t.Fatalf("LookupTXT after Present = (%v, %v)", vals, err)
	}
	if err := prov.CleanUp(ctx, "_acme-challenge.app.corp.example.", "tsig-digest-xyz"); err != nil {
		t.Fatalf("rfc2136 CleanUp failed: %v", err)
	}
	vals, err = LookupTXT(ctx, "_acme-challenge.app.corp.example.", []string{dnsSrv.addr})
	if err != nil || len(vals) != 0 {
		t.Fatalf("LookupTXT after CleanUp = (%v, %v), want empty", vals, err)
	}
}

func decodeUTF16LEBase64(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", err
	}
	if len(raw)%2 != 0 {
		return "", fmt.Errorf("odd UTF-16LE byte length %d", len(raw))
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	return string(utf16.Decode(u16)), nil
}

func TestMSDNSProvider_WinRM_And_PowerShellInjectionRejection(t *testing.T) {
	// 1. PowerShell injection rejection tests (run on all OSes).
	badInputs := []string{
		"'; Start-Process calc; '",
		"$(whoami)",
		"`id`",
		"host.corp;rm -rf /",
		"host.corp|evil",
		"host.corp&evil",
		"host.corp\nInvoke-Expression",
		`"quoted"`,
		"space inside",
	}
	for _, bad := range badInputs {
		if _, err := buildMSDNSPresentScript(bad, "corp.example", "_acme-challenge.app.corp.example", "validToken_123", 60); err == nil {
			t.Fatalf("expected buildMSDNSPresentScript to reject unsafe host %q", bad)
		}
		if _, err := buildMSDNSPresentScript("dc01.corp.example", bad, "_acme-challenge.app.corp.example", "validToken_123", 60); err == nil {
			t.Fatalf("expected buildMSDNSPresentScript to reject unsafe zone %q", bad)
		}
		if _, err := buildMSDNSPresentScript("dc01.corp.example", "corp.example", bad, "validToken_123", 60); err == nil {
			t.Fatalf("expected buildMSDNSPresentScript to reject unsafe fqdn %q", bad)
		}
		if _, err := buildMSDNSPresentScript("dc01.corp.example", "corp.example", "_acme-challenge.app.corp.example", bad, 60); err == nil {
			t.Fatalf("expected buildMSDNSPresentScript to reject unsafe TXT value %q", bad)
		}
		if _, err := buildMSDNSCleanUpScript("dc01.corp.example", "corp.example", "_acme-challenge.app.corp.example", bad); err == nil {
			t.Fatalf("expected buildMSDNSCleanUpScript to reject unsafe TXT value %q", bad)
		}
		if _, err := buildMSDNSCheckScript(bad, "corp.example"); err == nil {
			t.Fatalf("expected buildMSDNSCheckScript to reject unsafe host %q", bad)
		}
	}

	// 2. WinRM SOAP mock server testing full Create -> Command -> Receive -> Delete lifecycle
	const (
		winrmUser = `CORP\acme-dns-svc`
		winrmPass = "ADServicePass#2026"
	)

	var mu sync.Mutex
	var capturedScripts []string
	var createCalls, deleteCalls int
	forceNonZeroExit := false

	winrmSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != winrmUser || p != winrmPass {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		action := extractXMLElementText(body, "Action")

		mu.Lock()
		defer mu.Unlock()

		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch action {
		case "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create":
			createCalls++
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Body><rsp:Shell><rsp:ShellId>SHELL-UUID-001</rsp:ShellId></rsp:Shell></s:Body>
</s:Envelope>`))

		case "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command":
			args := extractXMLElementText(body, "Arguments")
			idx := strings.Index(args, "-EncodedCommand ")
			if idx >= 0 {
				b64 := strings.TrimSpace(args[idx+len("-EncodedCommand "):])
				if decoded, err := decodeUTF16LEBase64(b64); err == nil {
					capturedScripts = append(capturedScripts, decoded)
				}
			}
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Body><rsp:CommandResponse><rsp:CommandId>CMD-UUID-001</rsp:CommandId></rsp:CommandResponse></s:Body>
</s:Envelope>`))

		case "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive":
			exitCode := 0
			stderrElem := ""
			if forceNonZeroExit {
				exitCode = 1
				stderrElem = `<rsp:Stream Name="stderr">` + base64.StdEncoding.EncodeToString([]byte("Access is denied to DnsServer")) + `</rsp:Stream>`
			}
			fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Body>
    <rsp:ReceiveResponse>
      %s
      <rsp:CommandState CommandId="CMD-UUID-001" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
        <rsp:ExitCode>%d</rsp:ExitCode>
      </rsp:CommandState>
    </rsp:ReceiveResponse>
  </s:Body>
</s:Envelope>`, stderrElem, exitCode)

		case "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete":
			deleteCalls++
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>`))

		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	}))
	defer winrmSrv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: winrmSrv.Certificate().Raw})
	caFile := filepath.Join(t.TempDir(), "winrm-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write winrm ca: %v", err)
	}

	t.Setenv("TEST_WINRM_PASS", winrmPass)
	prov, err := NewProvider(ProviderConfig{
		Provider:  "msdns",
		MSDNSMode: "winrm",
		Host:      winrmSrv.URL,
		Zone:      "corp.example",
		Username:  winrmUser,
		Password:  "env://TEST_WINRM_PASS",
		CABundle:  caFile,
		TTL:       60,
	}, nil)
	if err != nil {
		t.Fatalf("NewProvider(msdns winrm) failed: %v", err)
	}

	ctx := context.Background()
	if err := prov.CheckConfig(ctx); err != nil {
		t.Fatalf("msdns CheckConfig failed: %v", err)
	}
	if err := prov.Present(ctx, "_acme-challenge.app.corp.example.", "msdns-digest-val"); err != nil {
		t.Fatalf("msdns Present failed: %v", err)
	}
	if err := prov.CleanUp(ctx, "_acme-challenge.app.corp.example.", "msdns-digest-val"); err != nil {
		t.Fatalf("msdns CleanUp failed: %v", err)
	}

	mu.Lock()
	if createCalls != 3 || deleteCalls != 3 {
		t.Fatalf("expected 3 WinRM shell Create/Delete cycles, got create=%d delete=%d", createCalls, deleteCalls)
	}
	if len(capturedScripts) != 3 {
		t.Fatalf("expected 3 captured PowerShell scripts, got %d", len(capturedScripts))
	}
	if !strings.Contains(capturedScripts[0], "Get-DnsServerZone") ||
		!strings.Contains(capturedScripts[1], "Add-DnsServerResourceRecordTxt") ||
		!strings.Contains(capturedScripts[1], "-Name '_acme-challenge.app'") ||
		!strings.Contains(capturedScripts[1], "-DescriptiveText 'msdns-digest-val'") ||
		!strings.Contains(capturedScripts[2], "Remove-DnsServerResourceRecord") {
		t.Fatalf("unexpected PowerShell scripts: %#v", capturedScripts)
	}
	forceNonZeroExit = true
	mu.Unlock()

	err = prov.Present(ctx, "_acme-challenge.app.corp.example.", "msdns-digest-val")
	if err == nil || !strings.Contains(err.Error(), "Access is denied to DnsServer") {
		t.Fatalf("expected stderr failure message, got: %v", err)
	}
	if strings.Contains(err.Error(), winrmPass) {
		t.Fatalf("msdns error leaked WinRM password: %v", err)
	}

	// 3. Test msdns mode=rfc2136 delegation
	dnsSrv := startMockDNSServer(t)
	dnsSrv.mu.Lock()
	dnsSrv.soaZones["ad.example."] = true
	dnsSrv.mu.Unlock()

	rfcMS, err := NewProvider(ProviderConfig{
		Provider:  "msdns",
		MSDNSMode: "rfc2136",
		Host:      dnsSrv.addr,
		Zone:      "ad.example.",
	}, nil)
	if err != nil {
		t.Fatalf("NewProvider(msdns rfc2136) failed: %v", err)
	}
	if err := rfcMS.Present(ctx, "_acme-challenge.srv.ad.example.", "ad-rfc2136-val"); err != nil {
		t.Fatalf("msdns rfc2136 Present failed: %v", err)
	}
}

func TestCloudflareProvider(t *testing.T) {
	const cfToken = "cf-mock-api-token-secret"

	var mu sync.Mutex
	records := map[string]struct{ name, content string }{}
	nextID := 1

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+cfToken {
			http.Error(w, `{"success":false,"errors":[{"code":10000,"message":"Unauthorized"}]}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/user/tokens/verify":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})

		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if r.URL.Query().Get("name") == "example.com" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result":  []map[string]string{{"id": "zone-123", "name": "example.com"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})

		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-123/dns_records":
			var body struct {
				Type    string `json:"type"`
				Name    string `json:"name"`
				Content string `json:"content"`
				TTL     int    `json:"ttl"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := fmt.Sprintf("rec-%d", nextID)
			nextID++
			records[id] = struct{ name, content string }{name: body.Name, content: body.Content}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": id}})

		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone-123/dns_records":
			qName := r.URL.Query().Get("name")
			var res []map[string]string
			for id, rec := range records {
				if rec.name == qName {
					// Simulate Cloudflare returning quoted TXT content.
					res = append(res, map[string]string{"id": id, "content": `"` + rec.content + `"`})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": res})

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/zone-123/dns_records/"):
			id := strings.TrimPrefix(r.URL.Path, "/zones/zone-123/dns_records/")
			delete(records, id)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("PEEP_DNS_CF_TOKEN", cfToken)
	p, err := newCloudflareProvider(ProviderConfig{Provider: "cloudflare"}, mustResolver(t))
	if err != nil {
		t.Fatalf("newCloudflareProvider failed: %v", err)
	}
	p.baseURL = srv.URL

	ctx := context.Background()
	if err := p.CheckConfig(ctx); err != nil {
		t.Fatalf("cloudflare CheckConfig failed: %v", err)
	}
	if err := p.Present(ctx, "_acme-challenge.sub.example.com.", "cf-digest-123"); err != nil {
		t.Fatalf("cloudflare Present failed: %v", err)
	}
	if err := p.CleanUp(ctx, "_acme-challenge.sub.example.com.", "cf-digest-123"); err != nil {
		t.Fatalf("cloudflare CleanUp failed: %v", err)
	}
	mu.Lock()
	if len(records) != 0 {
		t.Fatalf("expected 0 records remaining after CleanUp, got %d", len(records))
	}
	mu.Unlock()
}

func TestRoute53Provider_SigV4Verification(t *testing.T) {
	const (
		awsKey     = "AKIAIOSFODNN7EXAMPLE"
		awsSecret  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		awsSession = "FwoGZXIvYXdzEBYaDTestSessionToken"
	)

	fixedNow := time.Date(2026, 5, 10, 14, 30, 0, 0, time.UTC)
	var mu sync.Mutex
	var actions []string
	rrsets := map[string]*r53ResourceRecordSet{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)

		// Independently verify AWS SigV4 Authorization header.
		gotAuth := r.Header.Get("Authorization")
		verifyReq, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.RequestURI(), bytes.NewReader(body))
		verifyReq.Host = r.Host
		signAWSv4(verifyReq, body, awsKey, []byte(awsSecret), []byte(awsSession), "us-east-1", "route53", fixedNow)
		wantAuth := verifyReq.Header.Get("Authorization")
		if gotAuth != wantAuth {
			http.Error(w, fmt.Sprintf(`<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>got %s want %s</Message></Error></ErrorResponse>`, gotAuth, wantAuth), http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Amz-Security-Token") != awsSession {
			http.Error(w, `<ErrorResponse><Error><Code>InvalidToken</Code><Message>missing session token</Message></Error></ErrorResponse>`, http.StatusForbidden)
			return
		}

		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzones":
			_, _ = w.Write([]byte(`<ListHostedZonesResponse><HostedZones/></ListHostedZonesResponse>`))

		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzonesbyname":
			if r.URL.Query().Get("dnsname") == "example.com" {
				_, _ = w.Write([]byte(`<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/Z1234567890</Id><Name>example.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>`))
				return
			}
			_, _ = w.Write([]byte(`<ListHostedZonesByNameResponse><HostedZones/></ListHostedZonesByNameResponse>`))

		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone/Z1234567890/rrset":
			qName := CanonicalFQDN(r.URL.Query().Get("name"))
			var sets []r53ResourceRecordSet
			if cur, ok := rrsets[qName]; ok {
				sets = append(sets, *cur)
			}
			respXML, _ := xml.Marshal(struct {
				XMLName            xml.Name               `xml:"ListResourceRecordSetsResponse"`
				ResourceRecordSets []r53ResourceRecordSet `xml:"ResourceRecordSets>ResourceRecordSet"`
			}{ResourceRecordSets: sets})
			_, _ = w.Write(respXML)

		case r.Method == http.MethodPost && r.URL.Path == "/2013-04-01/hostedzone/Z1234567890/rrset":
			var reqXML r53ChangeBatchRequest
			if err := xml.Unmarshal(body, &reqXML); err != nil {
				http.Error(w, `<ErrorResponse><Error><Code>MalformedInput</Code><Message>bad xml</Message></Error></ErrorResponse>`, http.StatusBadRequest)
				return
			}
			if len(reqXML.ChangeBatch.Changes) != 1 {
				http.Error(w, `<ErrorResponse><Error><Code>InvalidChangeBatch</Code><Message>expected 1 change</Message></Error></ErrorResponse>`, http.StatusBadRequest)
				return
			}
			c := reqXML.ChangeBatch.Changes[0]
			if c.ResourceRecordSet.Name != "_acme-challenge.api.example.com." ||
				c.ResourceRecordSet.Type != "TXT" ||
				len(c.ResourceRecordSet.ResourceRecords) != 1 ||
				c.ResourceRecordSet.ResourceRecords[0].Value != `"r53-digest-abc"` {
				http.Error(w, `<ErrorResponse><Error><Code>InvalidChangeBatch</Code><Message>unexpected rrset</Message></Error></ErrorResponse>`, http.StatusBadRequest)
				return
			}
			switch c.Action {
			case "UPSERT":
				cp := c.ResourceRecordSet
				rrsets[cp.Name] = &cp
			case "DELETE":
				delete(rrsets, c.ResourceRecordSet.Name)
			}
			actions = append(actions, c.Action)
			_, _ = w.Write([]byte(`<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C123</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, err := newRoute53Provider(ProviderConfig{
		Provider:           "route53",
		AWSAccessKeyID:     awsKey,
		AWSSecretAccessKey: awsSecret,
		AWSSessionToken:    awsSession,
	}, mustResolver(t))
	if err != nil {
		t.Fatalf("newRoute53Provider failed: %v", err)
	}
	p.baseURL = srv.URL
	p.nowFn = func() time.Time { return fixedNow }

	ctx := context.Background()
	if err := p.CheckConfig(ctx); err != nil {
		t.Fatalf("route53 CheckConfig failed: %v", err)
	}
	if err := p.Present(ctx, "_acme-challenge.api.example.com", "r53-digest-abc"); err != nil {
		t.Fatalf("route53 Present failed: %v", err)
	}
	if err := p.CleanUp(ctx, "_acme-challenge.api.example.com", "r53-digest-abc"); err != nil {
		t.Fatalf("route53 CleanUp failed: %v", err)
	}

	mu.Lock()
	if len(actions) != 2 || actions[0] != "UPSERT" || actions[1] != "DELETE" {
		t.Fatalf("unexpected Route53 actions: %v", actions)
	}
	mu.Unlock()
}

func TestDigitalOceanProvider(t *testing.T) {
	const doToken = "dop_v1_mock_secret_token"

	var mu sync.Mutex
	records := map[int64]struct{ name, data string }{}
	var nextID int64 = 100

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+doToken {
			http.Error(w, `{"id":"unauthorized","message":"Unable to authenticate"}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/domains":
			_ = json.NewEncoder(w).Encode(map[string]any{"domains": []any{}})

		case r.Method == http.MethodGet && r.URL.Path == "/domains/example.org":
			_ = json.NewEncoder(w).Encode(map[string]any{"domain": map[string]string{"name": "example.org"}})

		case r.Method == http.MethodPost && r.URL.Path == "/domains/example.org/records":
			var body struct {
				Type string `json:"type"`
				Name string `json:"name"`
				Data string `json:"data"`
				TTL  int    `json:"ttl"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Name != "_acme-challenge.www" {
				http.Error(w, `{"message":"unexpected relative name"}`, http.StatusBadRequest)
				return
			}
			nextID++
			records[nextID] = struct{ name, data string }{name: body.Name, data: body.Data}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"domain_record": map[string]any{"id": nextID}})

		case r.Method == http.MethodGet && r.URL.Path == "/domains/example.org/records":
			var out []map[string]any
			for id, rec := range records {
				out = append(out, map[string]any{"id": id, "data": rec.data})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"domain_records": out})

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/domains/example.org/records/"):
			var id int64
			_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/domains/example.org/records/"), "%d", &id)
			delete(records, id)
			w.WriteHeader(http.StatusNoContent)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("PEEP_DNS_DO_TOKEN", doToken)
	p, err := newDigitalOceanProvider(ProviderConfig{Provider: "digitalocean"}, mustResolver(t))
	if err != nil {
		t.Fatalf("newDigitalOceanProvider failed: %v", err)
	}
	p.baseURL = srv.URL

	ctx := context.Background()
	if err := p.CheckConfig(ctx); err != nil {
		t.Fatalf("digitalocean CheckConfig failed: %v", err)
	}
	if err := p.Present(ctx, "_acme-challenge.www.example.org.", "do-digest-789"); err != nil {
		t.Fatalf("digitalocean Present failed: %v", err)
	}
	if err := p.CleanUp(ctx, "_acme-challenge.www.example.org.", "do-digest-789"); err != nil {
		t.Fatalf("digitalocean CleanUp failed: %v", err)
	}
	mu.Lock()
	if len(records) != 0 {
		t.Fatalf("expected 0 DO records remaining, got %d", len(records))
	}
	mu.Unlock()
}

func TestGCloudProvider_RS256JWTAndCloudDNS(t *testing.T) {
	// Generate an ephemeral RSA keypair for RS256 JWT verification.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey failed: %v", err)
	}
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey failed: %v", err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Bytes}))

	const (
		saEmail     = "peep-dns@demo-proj.iam.gserviceaccount.com"
		issuedToken = "ya29.mock-gcp-oauth2-bearer"
	)

	var mu sync.Mutex
	rrsets := map[string]*gcloudRRSet{} // fqdn -> rrset
	var jwtVerified bool

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		// OAuth2 token endpoint verifying RS256 JWT signature.
		if r.Method == http.MethodPost && r.URL.Path == "/token" {
			_ = r.ParseForm()
			if r.FormValue("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
				http.Error(w, "bad grant_type", http.StatusBadRequest)
				return
			}
			assertion := r.FormValue("assertion")
			parts := strings.Split(assertion, ".")
			if len(parts) != 3 {
				http.Error(w, "bad jwt", http.StatusBadRequest)
				return
			}
			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				http.Error(w, "bad jwt sig encoding", http.StatusBadRequest)
				return
			}
			digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			if err := rsa.VerifyPKCS1v15(&rsaKey.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
				http.Error(w, "invalid RS256 JWT signature", http.StatusUnauthorized)
				return
			}
			claimsRaw, _ := base64.RawURLEncoding.DecodeString(parts[1])
			var claims struct {
				Iss   string `json:"iss"`
				Scope string `json:"scope"`
				Aud   string `json:"aud"`
			}
			_ = json.Unmarshal(claimsRaw, &claims)
			if claims.Iss != saEmail || claims.Scope != gcloudDNSScope || claims.Aud != srv.URL+"/token" {
				http.Error(w, "invalid jwt claims", http.StatusUnauthorized)
				return
			}
			jwtVerified = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": issuedToken,
				"expires_in":   3600,
			})
			return
		}

		if r.Header.Get("Authorization") != "Bearer "+issuedToken {
			http.Error(w, `{"error":{"code":401,"message":"Invalid Credentials"}}`, http.StatusUnauthorized)
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/projects/demo-proj/managedZones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"managedZones": []map[string]string{
					{"name": "example-zone", "dnsName": "example.net."},
				},
			})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/projects/demo-proj/managedZones/example-zone/rrsets/"):
			rest := strings.TrimPrefix(r.URL.Path, "/projects/demo-proj/managedZones/example-zone/rrsets/")
			fqdn := strings.TrimSuffix(rest, "/TXT")
			rr, ok := rrsets[fqdn]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(rr)

		case r.Method == http.MethodPost && r.URL.Path == "/projects/demo-proj/managedZones/example-zone/changes":
			var ch gcloudChange
			if err := json.NewDecoder(r.Body).Decode(&ch); err != nil {
				http.Error(w, "bad change json", http.StatusBadRequest)
				return
			}
			for _, del := range ch.Deletions {
				delete(rrsets, del.Name)
			}
			for _, add := range ch.Additions {
				cp := add
				rrsets[add.Name] = &cp
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "1", "status": "done"})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	saJSON, _ := json.Marshal(map[string]string{
		"client_email": saEmail,
		"private_key":  privPEM,
		"project_id":   "demo-proj",
		"token_uri":    srv.URL + "/token",
	})

	p, err := newGCloudProvider(ProviderConfig{
		Provider:              "gcloud",
		GCPServiceAccountJSON: string(saJSON),
	}, mustResolver(t))
	if err != nil {
		t.Fatalf("newGCloudProvider failed: %v", err)
	}
	p.baseURL = srv.URL

	ctx := context.Background()
	if err := p.CheckConfig(ctx); err != nil {
		t.Fatalf("gcloud CheckConfig failed: %v", err)
	}

	fqdn := "_acme-challenge.app.example.net."
	if err := p.Present(ctx, fqdn, "gcp-digest-1"); err != nil {
		t.Fatalf("gcloud Present #1 failed: %v", err)
	}
	// Present second sibling TXT value (apex + wildcard)
	if err := p.Present(ctx, fqdn, "gcp-digest-2"); err != nil {
		t.Fatalf("gcloud Present #2 failed: %v", err)
	}

	mu.Lock()
	if !jwtVerified {
		t.Fatal("expected RS256 JWT signature verification on OAuth2 server")
	}
	if rrsets[fqdn] == nil || len(rrsets[fqdn].RRDatas) != 2 {
		t.Fatalf("expected 2 TXT rrdatas, got %+v", rrsets[fqdn])
	}
	mu.Unlock()

	// CleanUp first value -> second must remain
	if err := p.CleanUp(ctx, fqdn, "gcp-digest-1"); err != nil {
		t.Fatalf("gcloud CleanUp #1 failed: %v", err)
	}
	mu.Lock()
	if rrsets[fqdn] == nil || len(rrsets[fqdn].RRDatas) != 1 || rrsets[fqdn].RRDatas[0] != `"gcp-digest-2"` {
		t.Fatalf("expected only gcp-digest-2 remaining, got %+v", rrsets[fqdn])
	}
	mu.Unlock()

	// CleanUp second value -> rrset removed completely
	if err := p.CleanUp(ctx, fqdn, "gcp-digest-2"); err != nil {
		t.Fatalf("gcloud CleanUp #2 failed: %v", err)
	}
	mu.Lock()
	if rrsets[fqdn] != nil {
		t.Fatalf("expected rrset deleted, got %+v", rrsets[fqdn])
	}
	mu.Unlock()
}

func TestHookProvider(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test skipped on Windows")
	}

	tmpDir := t.TempDir()
	logFile := filepath.Join(tmpDir, "hook.log")
	scriptPath := filepath.Join(tmpDir, "dns-hook.sh")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s|%%s|%%s|%%s|%%s|%%s\\n' \"$1\" \"$2\" \"$3\" \"$PEEP_DNS_ACTION\" \"$PEEP_DNS_FQDN\" \"$PEEP_DNS_VALUE\" >> %q\n", logFile)
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write hook script: %v", err)
	}

	prov, err := NewProvider(ProviderConfig{
		Provider:    "hook",
		HookCommand: scriptPath,
	}, nil)
	if err != nil {
		t.Fatalf("NewProvider(hook) failed: %v", err)
	}

	ctx := context.Background()
	if err := prov.CheckConfig(ctx); err != nil {
		t.Fatalf("hook CheckConfig failed: %v", err)
	}
	if err := prov.Present(ctx, "_acme-challenge.example.com.", "hook-val-123"); err != nil {
		t.Fatalf("hook Present failed: %v", err)
	}
	if err := prov.CleanUp(ctx, "_acme-challenge.example.com.", "hook-val-123"); err != nil {
		t.Fatalf("hook CleanUp failed: %v", err)
	}

	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read hook log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 hook invocations, got %d (%q)", len(lines), string(data))
	}
	if lines[0] != "present|_acme-challenge.example.com|hook-val-123|present|_acme-challenge.example.com|hook-val-123" {
		t.Fatalf("unexpected present hook log: %q", lines[0])
	}
	if lines[1] != "cleanup|_acme-challenge.example.com|hook-val-123|cleanup|_acme-challenge.example.com|hook-val-123" {
		t.Fatalf("unexpected cleanup hook log: %q", lines[1])
	}

	// Unsafe FQDN or value must be rejected before invoking script.
	if err := prov.Present(ctx, "_acme-challenge.example.com;id", "valid-val"); err == nil {
		t.Fatal("expected hook to reject unsafe FQDN")
	}
	if err := prov.Present(ctx, "_acme-challenge.example.com", "bad$(whoami)val"); err == nil {
		t.Fatal("expected hook to reject unsafe TXT value")
	}
}

func TestRoute53Provider_DualAndSiblingTXT(t *testing.T) {
	var mu sync.Mutex
	rrsets := map[string]*r53ResourceRecordSet{
		"_acme-challenge.dual.example.com.": {
			Name: "_acme-challenge.dual.example.com.",
			Type: "TXT",
			TTL:  300,
			ResourceRecords: []r53ResourceRecord{
				{Value: `"existing-sibling-record"`},
			},
		},
		"_acme-challenge.solo.example.com.": {
			Name: "_acme-challenge.solo.example.com.",
			Type: "TXT",
			TTL:  180,
			ResourceRecords: []r53ResourceRecord{
				{Value: `"solo-token"`},
			},
		},
	}
	var lastDeleteTTL int
	var upsertCount, deleteCount int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone/ZDUAL/rrset":
			qName := CanonicalFQDN(r.URL.Query().Get("name"))
			var sets []r53ResourceRecordSet
			if cur, ok := rrsets[qName]; ok {
				sets = append(sets, *cur)
			}
			respXML, _ := xml.Marshal(struct {
				XMLName            xml.Name               `xml:"ListResourceRecordSetsResponse"`
				ResourceRecordSets []r53ResourceRecordSet `xml:"ResourceRecordSets>ResourceRecordSet"`
			}{ResourceRecordSets: sets})
			_, _ = w.Write(respXML)

		case r.Method == http.MethodPost && r.URL.Path == "/2013-04-01/hostedzone/ZDUAL/rrset":
			var reqXML r53ChangeBatchRequest
			body, _ := io.ReadAll(r.Body)
			if err := xml.Unmarshal(body, &reqXML); err != nil || len(reqXML.ChangeBatch.Changes) != 1 {
				http.Error(w, `<ErrorResponse><Error><Code>MalformedInput</Code><Message>bad xml</Message></Error></ErrorResponse>`, http.StatusBadRequest)
				return
			}
			c := reqXML.ChangeBatch.Changes[0]
			switch c.Action {
			case "UPSERT":
				upsertCount++
				cp := c.ResourceRecordSet
				rrsets[cp.Name] = &cp
			case "DELETE":
				cur := rrsets[c.ResourceRecordSet.Name]
				if cur == nil || cur.TTL != c.ResourceRecordSet.TTL || len(cur.ResourceRecords) != len(c.ResourceRecordSet.ResourceRecords) {
					http.Error(w, `<ErrorResponse><Error><Code>InvalidChangeBatch</Code><Message>DELETE RRSet mismatch</Message></Error></ErrorResponse>`, http.StatusBadRequest)
					return
				}
				deleteCount++
				lastDeleteTTL = c.ResourceRecordSet.TTL
				delete(rrsets, c.ResourceRecordSet.Name)
			}
			_, _ = w.Write([]byte(`<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, err := newRoute53Provider(ProviderConfig{
		Provider:           "route53",
		AWSAccessKeyID:     "AKIAEXAMPLE",
		AWSSecretAccessKey: "secret-example",
		HostedZoneID:       "ZDUAL",
		TTL:                60,
	}, mustResolver(t))
	if err != nil {
		t.Fatalf("newRoute53Provider failed: %v", err)
	}
	p.baseURL = srv.URL

	ctx := context.Background()
	fqdn := "_acme-challenge.dual.example.com."

	// Present two challenge values onto an RRSet that already has a sibling TXT.
	if err := p.Present(ctx, fqdn, "acme-val-1"); err != nil {
		t.Fatalf("Present #1 failed: %v", err)
	}
	if err := p.Present(ctx, fqdn, "acme-val-2"); err != nil {
		t.Fatalf("Present #2 failed: %v", err)
	}
	// Duplicate Present is a no-op.
	if err := p.Present(ctx, fqdn, "acme-val-1"); err != nil {
		t.Fatalf("duplicate Present failed: %v", err)
	}

	mu.Lock()
	if len(rrsets[fqdn].ResourceRecords) != 3 || rrsets[fqdn].TTL != 300 || upsertCount != 2 {
		t.Fatalf("unexpected merged RRSet: %+v (upserts=%d)", rrsets[fqdn], upsertCount)
	}
	mu.Unlock()

	// CleanUp val-1 -> sibling and val-2 survive via UPSERT.
	if err := p.CleanUp(ctx, fqdn, "acme-val-1"); err != nil {
		t.Fatalf("CleanUp #1 failed: %v", err)
	}
	// CleanUp val-2 -> sibling STILL survives via UPSERT.
	if err := p.CleanUp(ctx, fqdn, "acme-val-2"); err != nil {
		t.Fatalf("CleanUp #2 failed: %v", err)
	}
	mu.Lock()
	if rrsets[fqdn] == nil || len(rrsets[fqdn].ResourceRecords) != 1 || rrsets[fqdn].ResourceRecords[0].Value != `"existing-sibling-record"` {
		t.Fatalf("sibling TXT was clobbered: %+v", rrsets[fqdn])
	}
	mu.Unlock()

	// CleanUp the last value on solo RRSet issues exact DELETE matching TTL 180.
	if err := p.CleanUp(ctx, "_acme-challenge.solo.example.com.", "solo-token"); err != nil {
		t.Fatalf("CleanUp solo failed: %v", err)
	}
	mu.Lock()
	if rrsets["_acme-challenge.solo.example.com."] != nil || deleteCount != 1 || lastDeleteTTL != 180 {
		t.Fatalf("expected exact DELETE with TTL 180, got deleteCount=%d ttl=%d remaining=%+v",
			deleteCount, lastDeleteTTL, rrsets["_acme-challenge.solo.example.com."])
	}
	mu.Unlock()
}

func TestHTTPProviders_BlockRedirects(t *testing.T) {
	var evilHits atomic.Int32
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilSrv.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirSrv.Close()

	redirTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilSrv.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirTLS.Close()

	ctx := context.Background()

	// 1. Cloudflare
	cf, _ := newCloudflareProvider(ProviderConfig{Provider: "cloudflare", APIToken: "cf-tok"}, mustResolver(t))
	cf.baseURL = redirSrv.URL
	if err := cf.CheckConfig(ctx); err == nil {
		t.Fatal("expected cloudflare redirect to fail")
	}

	// 2. DigitalOcean
	do, _ := newDigitalOceanProvider(ProviderConfig{Provider: "digitalocean", APIToken: "do-tok"}, mustResolver(t))
	do.baseURL = redirSrv.URL
	if err := do.CheckConfig(ctx); err == nil {
		t.Fatal("expected digitalocean redirect to fail")
	}

	// 3. Route 53
	r53, _ := newRoute53Provider(ProviderConfig{
		Provider:           "route53",
		AWSAccessKeyID:     "AKIA",
		AWSSecretAccessKey: "secret",
		AWSSessionToken:    "sess-tok",
	}, mustResolver(t))
	r53.baseURL = redirSrv.URL
	if err := r53.CheckConfig(ctx); err == nil {
		t.Fatal("expected route53 redirect to fail")
	}

	// 4. Infoblox
	ibx, _ := newInfobloxProvider(ProviderConfig{
		Provider:           "infoblox",
		Host:               redirTLS.URL,
		Username:           "user",
		Password:           "pass",
		InsecureSkipVerify: true,
	}, mustResolver(t))
	if err := ibx.CheckConfig(ctx); err == nil {
		t.Fatal("expected infoblox redirect to fail")
	}

	// 5. MSDNS WinRM
	ms, _ := newMSDNSProvider(ProviderConfig{
		Provider:           "msdns",
		MSDNSMode:          "winrm",
		Host:               redirTLS.URL,
		Username:           "user",
		Password:           "pass",
		InsecureSkipVerify: true,
	}, mustResolver(t))
	if err := ms.CheckConfig(ctx); err == nil {
		t.Fatal("expected msdns winrm redirect to fail")
	}

	// 6. GCloud OAuth2 token exchange 307 redirect (must NOT replay JWT assertion body)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	saJSON, _ := json.Marshal(map[string]string{
		"client_email": "svc@proj.iam.gserviceaccount.com",
		"private_key":  privPEM,
		"project_id":   "proj",
		"token_uri":    redirSrv.URL + "/token",
	})
	gc, _ := newGCloudProvider(ProviderConfig{Provider: "gcloud", GCPServiceAccountJSON: string(saJSON)}, mustResolver(t))
	gc.baseURL = redirSrv.URL
	if err := gc.CheckConfig(ctx); err == nil {
		t.Fatal("expected gcloud token redirect to fail")
	}

	if evilHits.Load() != 0 {
		t.Fatalf("redirect target must never receive requests from DNS providers, got %d hits", evilHits.Load())
	}
}

func TestGCloudProvider_Hardening(t *testing.T) {
	ctx := context.Background()

	// 1. Secret from vault:// that does not start with '{' must NOT be opened as a file or leaked in error.
	const sensitiveVal = "TOP_SECRET_PEM_OR_B64_NEVER_LEAK_998877"
	vaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data":     map[string]any{"sa": sensitiveVal},
				"metadata": map[string]any{"version": 1},
			},
		})
	}))
	defer vaultSrv.Close()

	res, err := secrets.NewResolver(secrets.VaultConfig{Addr: vaultSrv.URL, Auth: "token", Token: "hvs.t"})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	defer res.Close()

	gcLeak, err := newGCloudProvider(ProviderConfig{
		Provider:              "gcloud",
		GCPServiceAccountJSON: "vault://secret/data/gcp#sa",
	}, res)
	if err != nil {
		t.Fatalf("newGCloudProvider: %v", err)
	}
	if _, err := gcLeak.loadServiceAccount(ctx); err == nil {
		t.Fatal("expected error for non-JSON vault secret")
	} else if strings.Contains(err.Error(), sensitiveVal) {
		t.Fatalf("gcloud error leaked raw secret bytes: %v", err)
	}

	// Also verify missing explicit file-like literal does not leak its content in error.
	secretLookingPath := "/nonexistent/SECRET_TOKEN_XYZ123.json"
	gcPath, _ := newGCloudProvider(ProviderConfig{Provider: "gcloud", GCPServiceAccountJSON: secretLookingPath}, mustResolver(t))
	if _, err := gcPath.loadServiceAccount(ctx); err == nil {
		t.Fatal("expected error for missing file")
	} else if strings.Contains(err.Error(), "SECRET_TOKEN_XYZ123") {
		t.Fatalf("gcloud error leaked path content: %v", err)
	}

	// 2. Non-loopback http:// token_uri rejected.
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	badTokenURI, _ := json.Marshal(map[string]string{
		"client_email": "svc@proj.iam.gserviceaccount.com",
		"private_key":  privPEM,
		"project_id":   "proj",
		"token_uri":    "http://oauth2.evil.example/token",
	})
	gcHTTP, _ := newGCloudProvider(ProviderConfig{Provider: "gcloud", GCPServiceAccountJSON: string(badTokenURI)}, mustResolver(t))
	if _, err := gcHTTP.loadServiceAccount(ctx); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected https:// token_uri error, got: %v", err)
	}

	// 3. Pagination (nextPageToken + dnsName), 401 token refresh, 409 conflict retry, GOOGLE_APPLICATION_CREDENTIALS, and Close().
	var mu sync.Mutex
	var tokenIssueCount int
	conflictOnce := true
	revokedOnce := true
	var sawDNSNameQuery bool
	var sawPage2 bool
	rrsets := map[string]*gcloudRRSet{}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPost && r.URL.Path == "/token" {
			tokenIssueCount++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": fmt.Sprintf("ya29.tok-%d", tokenIssueCount),
				"expires_in":   3600,
			})
			return
		}
		if r.Header.Get("Authorization") == "Bearer ya29.tok-1" && revokedOnce && strings.Contains(r.URL.Path, "/changes") {
			revokedOnce = false
			http.Error(w, `{"error":{"code":401,"message":"Invalid Credentials"}}`, http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/projects/demo-proj/managedZones" {
			if r.URL.Query().Get("dnsName") == "example.net." {
				sawDNSNameQuery = true
				if r.URL.Query().Get("pageToken") == "" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"managedZones":  []map[string]string{{"name": "other-zone", "dnsName": "other.net."}},
						"nextPageToken": "page-2",
					})
					return
				}
				sawPage2 = true
				_ = json.NewEncoder(w).Encode(map[string]any{
					"managedZones": []map[string]string{{"name": "target-zone", "dnsName": "example.net."}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"managedZones": []any{}})
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/projects/demo-proj/managedZones/target-zone/rrsets/") {
			rest := strings.TrimPrefix(r.URL.Path, "/projects/demo-proj/managedZones/target-zone/rrsets/")
			fqdn := strings.TrimSuffix(rest, "/TXT")
			if rr, ok := rrsets[fqdn]; ok {
				_ = json.NewEncoder(w).Encode(rr)
				return
			}
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/projects/demo-proj/managedZones/target-zone/changes" {
			if conflictOnce {
				conflictOnce = false
				http.Error(w, `{"error":{"code":409,"message":"conflict"}}`, http.StatusConflict)
				return
			}
			var ch gcloudChange
			_ = json.NewDecoder(r.Body).Decode(&ch)
			for _, d := range ch.Deletions {
				delete(rrsets, d.Name)
			}
			for _, a := range ch.Additions {
				cp := a
				rrsets[a.Name] = &cp
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "1", "status": "done"})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	saFile := filepath.Join(t.TempDir(), "gcp-sa.json")
	validSA, _ := json.Marshal(map[string]string{
		"client_email": "svc@demo-proj.iam.gserviceaccount.com",
		"private_key":  privPEM,
		"project_id":   "demo-proj",
		"token_uri":    srv.URL + "/token",
	})
	if err := os.WriteFile(saFile, validSA, 0o600); err != nil {
		t.Fatalf("write sa file: %v", err)
	}
	t.Setenv("PEEP_DNS_GCP_SA_JSON", "")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", saFile)

	gc, err := newGCloudProvider(ProviderConfig{Provider: "gcloud"}, mustResolver(t))
	if err != nil {
		t.Fatalf("newGCloudProvider: %v", err)
	}
	gc.baseURL = srv.URL

	if err := gc.Present(ctx, "_acme-challenge.api.example.net.", "gcp-retry-val"); err != nil {
		t.Fatalf("gcloud Present with pagination + 401 refresh + 409 retry failed: %v", err)
	}

	mu.Lock()
	if !sawDNSNameQuery || !sawPage2 {
		t.Fatalf("expected dnsName query and page-2 pagination (sawDNSName=%v sawPage2=%v)", sawDNSNameQuery, sawPage2)
	}
	if tokenIssueCount != 2 {
		t.Fatalf("expected 2 OAuth2 token exchanges (initial + 401 refresh), got %d", tokenIssueCount)
	}
	mu.Unlock()

	gc.Close()
	gc.mu.Lock()
	if gc.accessToken != nil {
		t.Fatal("expected Close() to clear cached accessToken")
	}
	gc.mu.Unlock()
}

func TestMSDNSProvider_Hardening(t *testing.T) {
	// 1. PowerShell scripts prepend $ErrorActionPreference = 'Stop' and pass -ErrorAction Stop.
	sPres, err := buildMSDNSPresentScript("dc01.corp.example", "corp.example", "_acme-challenge.app.corp.example", "tok123", 60)
	if err != nil {
		t.Fatalf("buildMSDNSPresentScript failed: %v", err)
	}
	if !strings.HasPrefix(sPres, "$ErrorActionPreference = 'Stop'; ") || !strings.Contains(sPres, "-ErrorAction Stop") {
		t.Fatalf("present script missing Stop error action: %s", sPres)
	}

	// Zone apex record ("@") remains supported for relative node name.
	sApex, err := buildMSDNSPresentScript("dc01.corp.example", "corp.example", "corp.example", "tok123", 60)
	if err != nil || !strings.Contains(sApex, "-Name '@'") {
		t.Fatalf("apex present script = (%q, %v)", sApex, err)
	}

	sClean, err := buildMSDNSCleanUpScript("dc01.corp.example", "corp.example", "_acme-challenge.app.corp.example", "tok123")
	if err != nil || !strings.HasPrefix(sClean, "$ErrorActionPreference = 'Stop'; ") || !strings.Contains(sClean, "-ErrorAction Stop") {
		t.Fatalf("cleanup script missing Stop error action: (%q, %v)", sClean, err)
	}

	sCheck, err := buildMSDNSCheckScript("dc01.corp.example", "corp.example")
	if err != nil || !strings.HasPrefix(sCheck, "$ErrorActionPreference = 'Stop'; ") || !strings.Contains(sCheck, "-ErrorAction Stop") {
		t.Fatalf("check script missing Stop error action: (%q, %v)", sCheck, err)
	}

	// 2. WinRM Basic Auth enforces HTTPS and refuses silent HTTP fallback on port 5985.
	if _, _, err := buildWinRMEndpoint("dc01.corp.example", 5985, false, false); err == nil {
		t.Fatal("expected WinRM port 5985 without allowInsecureHTTP to fail")
	}
	if _, _, err := buildWinRMEndpoint("http://dc01.corp.example:5985/wsman", 0, false, false); err == nil {
		t.Fatal("expected explicit http:// WinRM endpoint without allowInsecureHTTP to fail")
	}
	if ep, _, err := buildWinRMEndpoint("dc01.corp.example", 5985, false, true); err != nil || ep != "http://dc01.corp.example:5985/wsman" {
		t.Fatalf("expected explicit allowInsecureHTTP opt-in to allow HTTP, got (%q, %v)", ep, err)
	}
	if ep, _, err := buildWinRMEndpoint("dc01.corp.example", 0, false, false); err != nil || ep != "https://dc01.corp.example:5986/wsman" {
		t.Fatalf("expected default WinRM HTTPS 5986 endpoint, got (%q, %v)", ep, err)
	}

	// 3. WinRM HTTP client timeout > SOAP OperationTimeout (60s) and PreferredResolvers prefers AD DNS server.
	msProv, err := newMSDNSProvider(ProviderConfig{
		Provider:  "msdns",
		MSDNSMode: "winrm",
		Host:      "dc01.corp.example",
		Resolvers: []string{"10.0.0.53"},
	}, mustResolver(t))
	if err != nil {
		t.Fatalf("newMSDNSProvider: %v", err)
	}
	if msProv.httpClient.Timeout <= 60*time.Second {
		t.Fatalf("expected WinRM HTTP timeout > 60s, got %v", msProv.httpClient.Timeout)
	}
	prefs := msProv.PreferredResolvers()
	if len(prefs) != 2 || prefs[0] != "dc01.corp.example:53" || prefs[1] != "10.0.0.53:53" {
		t.Fatalf("unexpected PreferredResolvers: %v", prefs)
	}

	// 4. parseWinRMReceive rejects missing or non-numeric ExitCode on Done state.
	missingExitXML := []byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Body><rsp:ReceiveResponse><rsp:CommandState CommandId="C1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"/></rsp:ReceiveResponse></s:Body>
</s:Envelope>`)
	if _, _, _, err := parseWinRMReceive(missingExitXML); err == nil {
		t.Fatal("expected error when Done response omits ExitCode")
	}

	badExitXML := []byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Body><rsp:ReceiveResponse><rsp:CommandState CommandId="C1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>nan</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body>
</s:Envelope>`)
	if _, _, _, err := parseWinRMReceive(badExitXML); err == nil {
		t.Fatal("expected error when Done response has non-numeric ExitCode")
	}
}

func TestValidators_ManualCleanUp_And_InfobloxRefEscaping(t *testing.T) {
	// 1. ValidateDNSName rejects "@", while validateRelativeDNSName accepts "@".
	if err := ValidateDNSName("@"); err == nil {
		t.Fatal("expected ValidateDNSName(\"@\") to fail")
	}
	if err := validateRelativeDNSName("@"); err != nil {
		t.Fatalf("expected validateRelativeDNSName(\"@\") to pass, got: %v", err)
	}

	// 2. ManualProvider.CleanUp validates inputs.
	var buf bytes.Buffer
	m := newManualProvider(ProviderConfig{}, &buf)
	if err := m.CleanUp(context.Background(), "@", "valid-token"); err == nil {
		t.Fatal("expected ManualProvider.CleanUp to reject '@' FQDN")
	}
	if err := m.CleanUp(context.Background(), "_acme-challenge.example.com", "bad$(whoami)"); err == nil {
		t.Fatal("expected ManualProvider.CleanUp to reject unsafe TXT value")
	}

	// 3. Infoblox wapiURL escapes _ref segments containing '?', '#', and spaces.
	var gotRawQuery string
	var gotEscapedPath string
	ibxSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode([]map[string]string{
				{"_ref": "record:txt/abc123:name/My View?inject=1#frag"},
			})
		case http.MethodDelete:
			gotRawQuery = r.URL.RawQuery
			gotEscapedPath = r.URL.EscapedPath()
			_ = json.NewEncoder(w).Encode("ok")
		}
	}))
	defer ibxSrv.Close()

	ibx, err := newInfobloxProvider(ProviderConfig{
		Provider:           "infoblox",
		Host:               ibxSrv.URL,
		Username:           "u",
		Password:           "p",
		InsecureSkipVerify: true,
	}, mustResolver(t))
	if err != nil {
		t.Fatalf("newInfobloxProvider: %v", err)
	}
	if err := ibx.CleanUp(context.Background(), "_acme-challenge.example.com.", "val123"); err != nil {
		t.Fatalf("infoblox CleanUp failed: %v", err)
	}
	if gotRawQuery != "" {
		t.Fatalf("expected empty RawQuery when _ref contains '?', got %q", gotRawQuery)
	}
	if !strings.Contains(gotEscapedPath, "My%20View%3Finject=1%23frag") {
		t.Fatalf("expected escaped _ref segment in path, got %q", gotEscapedPath)
	}
}

func mustResolver(t *testing.T) *secrets.Resolver {
	t.Helper()
	r, err := secrets.NewResolver(secrets.VaultConfig{})
	if err != nil {
		t.Fatalf("NewResolver failed: %v", err)
	}
	return r
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestSEC05_BUG31_BUG12_BUG25_InfobloxHTTPSIPv6AndRoute53GlobalSigningRegion(t *testing.T) {
	// SEC-05: cleartext http:// Infoblox URL rejected unless allowInsecureHTTP is true
	if _, err := buildInfobloxBaseURL("http://gm.corp.example.com", 0, false); err == nil {
		t.Fatal("expected http:// Infoblox URL without allowInsecureHTTP to fail")
	}
	if _, err := buildInfobloxBaseURL("HTTP://gm.corp.example.com", 0, false); err == nil {
		t.Fatal("expected uppercase HTTP:// Infoblox URL without allowInsecureHTTP to fail")
	}
	if got, err := buildInfobloxBaseURL("http://gm.corp.example.com/", 0, true); err != nil || got != "http://gm.corp.example.com" {
		t.Fatalf("expected allowInsecureHTTP=true to allow http://, got (%q, %v)", got, err)
	}

	// BUG-31: uppercase HTTPS:// and bare IPv6 host with port==0 and port>0
	if got, err := buildInfobloxBaseURL("HTTPS://gm.corp.example.com/", 0, false); err != nil || got != "https://gm.corp.example.com" {
		t.Fatalf("uppercase HTTPS:// = (%q, %v), want https://gm.corp.example.com", got, err)
	}
	if got, err := buildInfobloxBaseURL("2001:db8::10", 0, false); err != nil || got != "https://[2001:db8::10]" {
		t.Fatalf("bare IPv6 port=0 = (%q, %v), want https://[2001:db8::10]", got, err)
	}
	if got, err := buildInfobloxBaseURL("[2001:db8::10]", 0, false); err != nil || got != "https://[2001:db8::10]" {
		t.Fatalf("bracketed IPv6 port=0 = (%q, %v), want https://[2001:db8::10]", got, err)
	}
	if got, err := buildInfobloxBaseURL("2001:db8::10", 8443, false); err != nil || got != "https://[2001:db8::10]:8443" {
		t.Fatalf("bare IPv6 port=8443 = (%q, %v), want https://[2001:db8::10]:8443", got, err)
	}

	// BUG-12: Route53Provider targeting global defaultRoute53BaseURL MUST sign SigV4 with us-east-1 even when AWSRegion is eu-west-1
	r53, err := newRoute53Provider(ProviderConfig{
		Provider:           "route53",
		AWSRegion:          "eu-west-1",
		AWSAccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		AWSSecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	}, mustResolver(t))
	if err != nil {
		t.Fatalf("newRoute53Provider: %v", err)
	}
	var capturedAuth string
	r53.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		capturedAuth = req.Header.Get("Authorization")
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`<ListHostedZonesResponse><HostedZones/></ListHostedZonesResponse>`)),
			Header:     make(http.Header),
		}, nil
	})
	if err := r53.CheckConfig(context.Background()); err != nil {
		t.Fatalf("r53.CheckConfig: %v", err)
	}
	if !strings.Contains(capturedAuth, "/us-east-1/route53/aws4_request") {
		t.Fatalf("BUG-12: expected global Route 53 SigV4 credential scope to use us-east-1, got: %s", capturedAuth)
	}

	// BUG-25: Close() exposed on all HTTP-based DNS providers
	r53.Close()
	if cf, err := newCloudflareProvider(ProviderConfig{Provider: "cloudflare", APIToken: "t"}, mustResolver(t)); err == nil {
		cf.Close()
	}
	if do, err := newDigitalOceanProvider(ProviderConfig{Provider: "digitalocean", APIToken: "t"}, mustResolver(t)); err == nil {
		do.Close()
	}
	if ibx, err := newInfobloxProvider(ProviderConfig{Provider: "infoblox", Host: "gm.corp.example"}, mustResolver(t)); err == nil {
		ibx.Close()
	}
	if ms, err := newMSDNSProvider(ProviderConfig{Provider: "msdns", MSDNSMode: "winrm", Host: "dc01.corp.example"}, mustResolver(t)); err == nil {
		ms.Close()
	}
}
