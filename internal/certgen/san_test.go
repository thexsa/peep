package certgen

import (
	"net/url"
	"reflect"
	"testing"
)

func TestClassifySANs_BareAndExplicitAndDeduplication(t *testing.T) {
	inputs := []string{
		"Example.COM",
		"*.example.com",
		"*.local",
		"localhost",
		"192.0.2.10",
		"::1",
		"[2001:db8::1]",
		"spiffe://cluster.local/ns/prod/sa/api",
		"ops@Example.COM",
		// Explicit prefixes + duplicates to verify dedup preserving order.
		"DNS:example.com",
		"DNS:api.example.com",
		"IP:192.0.2.10",
		"IP:10.0.0.1",
		"URI:https://service.example.com/identity",
		"URI:spiffe://cluster.local/ns/prod/sa/api",
		"email:sec@example.com",
		"EMAIL:ops@example.com",
		// IDNA Punycode normalization + existing A-label preservation.
		"münchen.de",
		"Bücher.example",
		"日本語.jp",
		"xn--mnchen-3ya.de", // duplicate of münchen.de after normalization
	}

	got, err := ClassifySANs(inputs)
	if err != nil {
		t.Fatalf("ClassifySANs: %v", err)
	}

	wantDNS := []string{
		"example.com",
		"*.example.com",
		"*.local",
		"localhost",
		"api.example.com",
		"xn--mnchen-3ya.de",
		"xn--bcher-kva.example",
		"xn--wgv71a119e.jp",
	}
	if !reflect.DeepEqual(got.DNSNames, wantDNS) {
		t.Errorf("DNSNames:\n got:  %#v\n want: %#v", got.DNSNames, wantDNS)
	}

	wantIPs := []string{"192.0.2.10", "::1", "2001:db8::1", "10.0.0.1"}
	if !reflect.DeepEqual(got.IPAddressStrings, wantIPs) {
		t.Errorf("IPAddressStrings:\n got:  %#v\n want: %#v", got.IPAddressStrings, wantIPs)
	}
	if len(got.IPAddresses) != len(wantIPs) {
		t.Errorf("len(IPAddresses)=%d, want %d", len(got.IPAddresses), len(wantIPs))
	}

	wantURIs := []string{
		"spiffe://cluster.local/ns/prod/sa/api",
		"https://service.example.com/identity",
	}
	if !reflect.DeepEqual(got.URIStrings, wantURIs) {
		t.Errorf("URIStrings:\n got:  %#v\n want: %#v", got.URIStrings, wantURIs)
	}
	if len(got.URIs) != len(wantURIs) {
		t.Errorf("len(URIs)=%d, want %d", len(got.URIs), len(wantURIs))
	}

	wantEmails := []string{"ops@example.com", "sec@example.com"}
	if !reflect.DeepEqual(got.EmailAddresses, wantEmails) {
		t.Errorf("EmailAddresses:\n got:  %#v\n want: %#v", got.EmailAddresses, wantEmails)
	}
}

func TestClassifySANs_RejectsIllegalWildcardsAndMalformedInputs(t *testing.T) {
	badInputs := []string{
		"*",
		"*.",
		"*.*.example.com",
		"foo*.example.com",
		"*foo.example.com",
		"sub.*.example.com",
		"*.com",
		"*.org",
		"DNS:",
		"IP:",
		"IP:not-an-ip",
		"IP:fe80::1%en0",
		"URI:",
		"URI:not-a-uri-without-scheme",
		"email:",
		"email:bad-email",
		"email:user@*.example.com",
		".example.com",
		"example.com.",
		"bad..example.com",
		"-bad.example.com",
		"bad-.example.com",
		"-münchen.de",
		"münchen-.de",
		"bad host.example.com",
	}

	for _, bad := range badInputs {
		if _, err := ClassifySANs([]string{bad}); err == nil {
			t.Errorf("expected ClassifySANs(%q) to fail, but it succeeded", bad)
		}
	}
}

func TestClassifySANs_MailtoAsURIAndUppercaseSchemeDedup(t *testing.T) {
	got, err := ClassifySANs([]string{"mailto:ops@example.com", "MAILTO:ops@example.com", "ops@example.com"})
	if err != nil {
		t.Fatalf("ClassifySANs: %v", err)
	}
	if !reflect.DeepEqual(got.URIStrings, []string{"mailto:ops@example.com"}) {
		t.Errorf("URIStrings = %#v, want [mailto:ops@example.com]", got.URIStrings)
	}
	if !reflect.DeepEqual(got.EmailAddresses, []string{"ops@example.com"}) {
		t.Errorf("EmailAddresses = %#v, want [ops@example.com]", got.EmailAddresses)
	}

	// Verify normalizeSANSet deduplicates duplicate uppercase-scheme URIs in SANSet.URIs.
	u1, _ := url.Parse("HTTPS://api.example.com/v1")
	u2, _ := url.Parse("HTTPS://api.example.com/v1")
	u3, _ := url.Parse("https://api.example.com/v1")
	norm, err := normalizeSANSet(SANSet{
		URIs:       []*url.URL{u1, u2, u3},
		URIStrings: []string{"HTTPS://api.example.com/v1"},
	})
	if err != nil {
		t.Fatalf("normalizeSANSet: %v", err)
	}
	if len(norm.URIs) != 1 || len(norm.URIStrings) != 1 || norm.URIStrings[0] != "https://api.example.com/v1" {
		t.Errorf("expected single deduplicated lowercase-scheme URI, got URIs=%v URIStrings=%v", norm.URIs, norm.URIStrings)
	}
}

func TestExtractSpecFromCert(t *testing.T) {
	signer, _, err := GeneratePrivateKey(KeyAlgECDSAP256)
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	sans, err := ClassifySANs([]string{
		"api.example.com",
		"*.api.example.com",
		"192.0.2.5",
		"2001:db8::5",
		"spiffe://cluster.local/ns/default/sa/api",
		"ops@example.com",
	})
	if err != nil {
		t.Fatalf("ClassifySANs: %v", err)
	}

	origSubj := SubjectSpec{
		CommonName:         "api.example.com",
		Organization:       "Acme Corp",
		OrganizationalUnit: "Platform",
		Country:            "US",
		Province:           "California",
		Locality:           "San Francisco",
		SerialNumber:       "12345",
	}

	cert, _, err := GenerateSelfSigned(CertConfig{
		Subject: origSubj,
		SANs:    sans,
		Profile: ProfileMTLS,
		Signer:  signer,
		Days:    90,
	})
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}

	gotSubj, gotSANs := ExtractSpecFromCert(cert)
	if gotSubj != origSubj {
		t.Errorf("SubjectSpec mismatch:\n got:  %+v\n want: %+v", gotSubj, origSubj)
	}
	if !reflect.DeepEqual(gotSANs.DNSNames, sans.DNSNames) {
		t.Errorf("DNSNames=%v, want %v", gotSANs.DNSNames, sans.DNSNames)
	}
	if !reflect.DeepEqual(gotSANs.IPAddressStrings, sans.IPAddressStrings) {
		t.Errorf("IPs=%v, want %v", gotSANs.IPAddressStrings, sans.IPAddressStrings)
	}
	if !reflect.DeepEqual(gotSANs.URIStrings, sans.URIStrings) {
		t.Errorf("URIs=%v, want %v", gotSANs.URIStrings, sans.URIStrings)
	}
	if !reflect.DeepEqual(gotSANs.EmailAddresses, sans.EmailAddresses) {
		t.Errorf("Emails=%v, want %v", gotSANs.EmailAddresses, sans.EmailAddresses)
	}
}
