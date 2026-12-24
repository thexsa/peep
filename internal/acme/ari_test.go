package acme

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestComputeCertIDRFC9773(t *testing.T) {
	aki := []byte{0x69, 0x88, 0x5b, 0x6b, 0x87, 0x46, 0x40, 0x41, 0xe1, 0xb3, 0x7b, 0x84, 0x7b, 0xab, 0xae, 0x2c, 0xbd, 0x69, 0xc1, 0xd6}
	wantAKI := base64.RawURLEncoding.EncodeToString(aki)

	t.Run("positive serial without high bit", func(t *testing.T) {
		cert := &x509.Certificate{
			AuthorityKeyId: aki,
			SerialNumber:   big.NewInt(0x010203),
		}
		got, err := ComputeCertID(cert)
		if err != nil {
			t.Fatalf("ComputeCertID: %v", err)
		}
		wantSerial := base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x02, 0x03})
		if got != wantAKI+"."+wantSerial {
			t.Fatalf("ComputeCertID = %q, want %q", got, wantAKI+"."+wantSerial)
		}
	})

	t.Run("positive serial with high bit set preserves DER leading zero", func(t *testing.T) {
		serial, ok := new(big.Int).SetString("87654321fedcba98", 16)
		if !ok {
			t.Fatal("parse hex serial")
		}
		cert := &x509.Certificate{
			AuthorityKeyId: aki,
			SerialNumber:   serial,
		}
		got, err := ComputeCertID(cert)
		if err != nil {
			t.Fatalf("ComputeCertID: %v", err)
		}
		// High bit of 0x87 is 1, so ASN.1 DER INTEGER value octets MUST include leading 0x00
		expectedBytes := []byte{0x00, 0x87, 0x65, 0x43, 0x21, 0xfe, 0xdc, 0xba, 0x98}
		wantSerial := base64.RawURLEncoding.EncodeToString(expectedBytes)
		if got != wantAKI+"."+wantSerial {
			t.Fatalf("ComputeCertID = %q, want %q", got, wantAKI+"."+wantSerial)
		}
	})

	t.Run("missing AKI returns error", func(t *testing.T) {
		cert := &x509.Certificate{
			SerialNumber: big.NewInt(42),
		}
		if _, err := ComputeCertID(cert); err == nil {
			t.Fatalf("expected error when AKI is missing")
		}
	})
}

func TestShouldRenewThresholdsAndARI(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cert := &x509.Certificate{
		NotBefore:    now.Add(-30 * 24 * time.Hour),
		NotAfter:     now.Add(60 * 24 * time.Hour), // 90-day cert with 60 days remaining
		SerialNumber: big.NewInt(12345),
	}

	// 60 days left out of 90 -> NOT due under 33% (~30d) or fixed 30d
	if renew, reason := ShouldRenew(cert, "33%", nil, now); renew {
		t.Fatalf("expected no renewal at 60d/90d (33%%), got renew=true: %s", reason)
	}
	if renew, reason := ShouldRenew(cert, "30d", nil, now); renew {
		t.Fatalf("expected no renewal at 60d/90d (30d), got renew=true: %s", reason)
	}

	// 25 days left -> due under both 33% and 30d
	later := now.Add(35 * 24 * time.Hour)
	if renew, reason := ShouldRenew(cert, "33%", nil, later); !renew {
		t.Fatalf("expected renewal at 25d/90d (33%%), got renew=false: %s", reason)
	}
	if renew, reason := ShouldRenew(cert, "30d", nil, later); !renew || !strings.Contains(reason, "30d threshold") {
		t.Fatalf("expected renewal at 25d/90d (30d), got (%v, %q)", renew, reason)
	}

	// ARI load spreading: inside [Start, End] BEFORE ARISelectedTime does NOT trigger early;
	// AT or AFTER ARISelectedTime triggers immediately even with 60 days remaining.
	ariActive := &ARIResponse{
		CertID: "test.cert",
		SuggestedWindow: ARIWindow{
			Start: now.Add(-1 * time.Hour),
			End:   now.Add(23 * time.Hour),
		},
		ExplanationURL: "https://ca.example/incident/42",
	}
	selected := ARISelectedTime(cert, ariActive)
	if selected.Before(ariActive.SuggestedWindow.Start) || selected.After(ariActive.SuggestedWindow.End) {
		t.Fatalf("ARISelectedTime %v outside window [%v, %v]", selected, ariActive.SuggestedWindow.Start, ariActive.SuggestedWindow.End)
	}
	if selected.After(ariActive.SuggestedWindow.Start.Add(time.Minute)) {
		beforeSelected := selected.Add(-time.Minute)
		if renew, reason := ShouldRenew(cert, "30d", ariActive, beforeSelected); renew {
			t.Fatalf("expected load-spreading defer before ARISelectedTime (%v), got renew=true: %s", selected, reason)
		}
	}
	renew, reason := ShouldRenew(cert, "30d", ariActive, selected)
	if !renew || !strings.Contains(reason, "ARI early renewal window active") {
		t.Fatalf("expected ARI early renewal trigger at selected time %v, got (%v, %q)", selected, renew, reason)
	}

	// Elapsed ARI window always triggers immediately
	ariElapsed := &ARIResponse{
		CertID: "test.cert",
		SuggestedWindow: ARIWindow{
			Start: now.Add(-4 * time.Hour),
			End:   now.Add(-1 * time.Hour),
		},
	}
	if renew, reason := ShouldRenew(cert, "30d", ariElapsed, now); !renew || !strings.Contains(reason, "ARI early renewal window active") {
		t.Fatalf("expected elapsed ARI window to trigger renewal, got (%v, %q)", renew, reason)
	}

	// NaN/Inf renewBeforeSpec never disables renewal permanently (falls back to 33%)
	for _, badSpec := range []string{"NaN%", "Inf%", "-Inf%"} {
		if renew, reason := ShouldRenew(cert, badSpec, nil, later); !renew {
			t.Fatalf("expected %q fallback to renew at 25d/90d, got renew=false (%s)", badSpec, reason)
		}
	}

	// Future ARI window does not trigger early
	ariFuture := &ARIResponse{
		CertID: "test.cert",
		SuggestedWindow: ARIWindow{
			Start: now.Add(20 * 24 * time.Hour),
			End:   now.Add(22 * 24 * time.Hour),
		},
	}
	if renew, reason := ShouldRenew(cert, "30d", ariFuture, now); renew {
		t.Fatalf("expected future ARI window not to trigger renewal, got %q", reason)
	}

	// Expired cert always triggers
	expiredNow := cert.NotAfter.Add(time.Minute)
	if renew, _ := ShouldRenew(cert, "1d", nil, expiredNow); !renew {
		t.Fatalf("expected expired certificate to require renewal")
	}
}

func TestFetchRenewalInfoFromMockACME(t *testing.T) {
	mock := newMockACMEServer(t)
	httpClient, err := BuildHTTPClient(mock.caBundle, 10*time.Second)
	if err != nil {
		t.Fatalf("BuildHTTPClient: %v", err)
	}

	cert := &x509.Certificate{
		AuthorityKeyId: mock.interCert.SubjectKeyId,
		SerialNumber:   big.NewInt(0x88776655),
	}
	certID, err := ComputeCertID(cert)
	if err != nil {
		t.Fatalf("ComputeCertID: %v", err)
	}

	wantStart := time.Now().Add(-30 * time.Minute).UTC().Truncate(time.Second)
	wantEnd := time.Now().Add(12 * time.Hour).UTC().Truncate(time.Second)
	mock.SetARIWindow(certID, wantStart, wantEnd, "https://status.example/ari")

	ari, err := FetchRenewalInfo(context.Background(), httpClient, mock.DirectoryURL(), cert)
	if err != nil {
		t.Fatalf("FetchRenewalInfo: %v", err)
	}
	if ari == nil {
		t.Fatalf("expected non-nil ARIResponse")
	}
	if ari.CertID != certID {
		t.Fatalf("CertID = %q, want %q", ari.CertID, certID)
	}
	if !ari.SuggestedWindow.Start.Equal(wantStart) || !ari.SuggestedWindow.End.Equal(wantEnd) {
		t.Fatalf("ARI window = %+v, want [%v, %v]", ari.SuggestedWindow, wantStart, wantEnd)
	}
	if ari.ExplanationURL != "https://status.example/ari" {
		t.Fatalf("ExplanationURL = %q", ari.ExplanationURL)
	}
	if ari.RetryAfter != 21600*time.Second {
		t.Fatalf("RetryAfter = %v, want 6h", ari.RetryAfter)
	}

	// When CA does not advertise renewalInfo, FetchRenewalInfo returns (nil, nil) cleanly.
	mock.mu.Lock()
	mock.advertiseARI = false
	mock.mu.Unlock()

	noARI, err := FetchRenewalInfo(context.Background(), httpClient, mock.DirectoryURL(), cert)
	if err != nil || noARI != nil {
		t.Fatalf("expected (nil, nil) when ARI not advertised, got (%+v, %v)", noARI, err)
	}
}

func TestARIResponseJSONRetryAfterSeconds(t *testing.T) {
	orig := ARIResponse{
		CertID: "aki.serial",
		SuggestedWindow: ARIWindow{
			Start: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
			End:   time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC),
		},
		ExplanationURL: "https://ca.example/ari",
		RetryAfter:     6 * time.Hour,
	}
	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"retry_after_seconds":21600`) {
		t.Fatalf("expected retry_after_seconds=21600 (seconds, not nanoseconds), got: %s", string(raw))
	}

	var decoded ARIResponse
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded.RetryAfter != 6*time.Hour {
		t.Fatalf("round-trip RetryAfter = %v, want 6h", decoded.RetryAfter)
	}
}

func TestFetchRenewalInfoRejectsInsecureHTTPURL(t *testing.T) {
	var evilARIURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"renewalInfo": evilARIURL,
		})
	}))
	defer srv.Close()

	cert := &x509.Certificate{
		AuthorityKeyId: []byte{1, 2, 3, 4},
		SerialNumber:   big.NewInt(99),
	}

	for _, badURL := range []string{"http://insecure.example/ari", "file:///etc/passwd", "ftp://evil.example/ari"} {
		evilARIURL = badURL
		_, err := FetchRenewalInfo(context.Background(), srv.Client(), srv.URL+"/directory", cert)
		if err == nil || !strings.Contains(err.Error(), "invalid CA renewalInfo URL") {
			t.Fatalf("expected rejection for CA renewalInfo URL %q, got err=%v", badURL, err)
		}
	}
}
