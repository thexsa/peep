package analyzer

import (
	"crypto/x509"
	"encoding/json"
	"time"
)

// HealthStatus represents the overall TLS health assessment.
type HealthStatus int

const (
	// MainCharacterEnergy — everything looks great, no issues found.
	MainCharacterEnergy HealthStatus = iota
	// MallCopCredentials — not broken, but there are concerns (weak config, expiring soon, etc.).
	MallCopCredentials
	// WrittenInCrayon — critical issues: expired certs, broken chains, dangerous ciphers.
	WrittenInCrayon
)

// String returns the label for a health status.
func (h HealthStatus) String() string {
	switch h {
	case MainCharacterEnergy:
		return "Main Character Energy"
	case MallCopCredentials:
		return "Mall Cop Credentials"
	case WrittenInCrayon:
		return "Appears to be Written in Crayon"
	default:
		return "Unknown"
	}
}

// MarshalJSON outputs the health status as a JSON string.
func (h HealthStatus) MarshalJSON() ([]byte, error) {
	var s string
	switch h {
	case MainCharacterEnergy:
		s = "pass"
	case MallCopCredentials:
		s = "warn"
	case WrittenInCrayon:
		s = "fail"
	default:
		s = "unknown"
	}
	return []byte(`"` + s + `"`), nil
}

// UnmarshalJSON parses a JSON health status string ("pass", "warn", "fail").
func (h *HealthStatus) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case `"pass"`, "0":
		*h = MainCharacterEnergy
	case `"warn"`, "1":
		*h = MallCopCredentials
	case `"fail"`, "2":
		*h = WrittenInCrayon
	default:
		*h = WrittenInCrayon
	}
	return nil
}

// Warning represents a single diagnostic finding.
type Warning struct {
	Code     string       `json:"code"`
	Severity HealthStatus `json:"severity"`
	Title    string       `json:"title"`
	Detail   string       `json:"detail"`
	Why      string       `json:"-"`
	Explain  string       `json:"explain,omitempty"`
	Fix      string       `json:"fix,omitempty"`
	DocRef   string       `json:"doc_ref,omitempty"`
}

// DualVerdict holds both browser-lenient and strict service/API verdicts.
// Modern browsers (Chrome, Firefox, Safari) dynamically rebuild chains,
// soft-fail on OCSP/CRL, and handle many misconfigurations gracefully.
// Programmatic clients (Go crypto/tls, OpenSSL, Java) enforce strict
// chain order, revocation checking, and reject aggressively.
type DualVerdict struct {
	BrowserVerdict HealthStatus `json:"browser_verdict"`
	ServiceVerdict HealthStatus `json:"service_verdict"`
	RootCauses     []string     `json:"root_causes,omitempty"` // warning codes that differ between verdicts
}

// TargetInfo holds information about the connection target.
type TargetInfo struct {
	Host      string `json:"host"`
	Port      string `json:"port"`
	IP        string `json:"ip"`
	Protocol  string `json:"protocol"`
	ProbeType string `json:"probe_type"`
	SNI       string `json:"sni,omitempty"`
	ConnectTo string `json:"connect_to,omitempty"`
	File      string `json:"file,omitempty"`
}

// HandshakeAnalysis holds the TLS handshake assessment.
type HandshakeAnalysis struct {
	TLSVersion          string       `json:"tls_version"`
	TLSVersionRaw       uint16       `json:"tls_version_raw"`
	CipherSuite         string       `json:"cipher_suite"`
	CipherSuiteRaw      uint16       `json:"cipher_suite_raw"`
	ALPN                string       `json:"alpn,omitempty"`
	ClientCertRequested bool         `json:"client_cert_requested,omitempty"`
	ClientCertRequired  bool         `json:"client_cert_required,omitempty"`
	AcceptableCAs       []string     `json:"acceptable_cas,omitempty"`
	CipherGrade         HealthStatus `json:"cipher_grade"`
	VersionGrade        HealthStatus `json:"version_grade"`
	OverallGrade        HealthStatus `json:"overall_grade"`
}

// KeyMatchResult holds the result of verifying a local private key against a certificate.
type KeyMatchResult struct {
	Checked     bool   `json:"checked"`
	Matched     bool   `json:"matched"`
	KeyType     string `json:"key_type"`
	KeyBits     int    `json:"key_bits,omitempty"`
	CertKeyType string `json:"cert_key_type"`
	CertKeyBits int    `json:"cert_key_bits,omitempty"`
	Detail      string `json:"detail"`
}

// CertRole identifies a certificate's position in the chain.
type CertRole int

const (
	RoleLeaf CertRole = iota
	RoleIntermediate
	RoleRoot
)

// String returns the label for a cert role.
func (r CertRole) String() string {
	switch r {
	case RoleLeaf:
		return "Leaf"
	case RoleIntermediate:
		return "Issuing CA"
	case RoleRoot:
		return "Root CA"
	default:
		return "Unknown"
	}
}

// MarshalJSON outputs the cert role as a JSON string.
func (r CertRole) MarshalJSON() ([]byte, error) {
	var s string
	switch r {
	case RoleLeaf:
		s = "leaf"
	case RoleIntermediate:
		s = "intermediate"
	case RoleRoot:
		s = "root"
	default:
		s = "unknown"
	}
	return []byte(`"` + s + `"`), nil
}

// UnmarshalJSON parses a JSON certificate role string ("leaf", "intermediate", "root").
func (r *CertRole) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case `"leaf"`, "0":
		*r = RoleLeaf
	case `"intermediate"`, "1":
		*r = RoleIntermediate
	case `"root"`, "2":
		*r = RoleRoot
	default:
		*r = RoleLeaf
	}
	return nil
}

// RoleExplanation returns a plain-English explanation of what this role means.
func (r CertRole) RoleExplanation() string {
	switch r {
	case RoleLeaf:
		return "This is the server's identity cert — the one that proves \"I am who I say I am.\" " +
			"It matches the hostname you typed and cannot sign other certs."
	case RoleIntermediate:
		return "The notary. This cert vouches for the leaf. " +
			"The server MUST send this or browsers will throw a tantrum. " +
			"When someone says 'install the CA cert,' this is usually what they mean."
	case RoleRoot:
		return "The boss. Lives in your OS/browser trust store. " +
			"The server shouldn't send this — your machine already has it. " +
			"If it's in the chain, it's dead weight."
	default:
		return ""
	}
}

// CertAnalysis holds the assessment of a single certificate.
type CertAnalysis struct {
	Depth           int               `json:"depth"`
	Role            CertRole          `json:"role"`
	Subject         string            `json:"subject"`
	Issuer          string            `json:"issuer"`
	CommonName      string            `json:"common_name"`
	Organization    string            `json:"organization,omitempty"`
	DNSNames        []string          `json:"dns_names,omitempty"`
	IPAddresses     []string          `json:"ip_addresses,omitempty"`
	EmailAddresses  []string          `json:"email_addresses,omitempty"`
	URIs            []string          `json:"uris,omitempty"`
	OtherSANTypes   []string          `json:"other_san_types,omitempty"`
	HasNonHostSANs  bool              `json:"has_non_host_sans,omitempty"`
	IssuingCertURLs []string          `json:"issuing_cert_urls,omitempty"`
	NotBefore       time.Time         `json:"not_before"`
	NotAfter        time.Time         `json:"not_after"`
	DaysRemaining   int               `json:"days_remaining"`
	IsExpired       bool              `json:"is_expired"`
	IsNotYetValid   bool              `json:"is_not_yet_valid,omitempty"`
	ExpiryGrade     HealthStatus      `json:"expiry_grade"`
	SerialNumber    string            `json:"serial_number"`
	SignatureAlg    string            `json:"signature_algorithm"`
	SignatureGrade  HealthStatus      `json:"signature_grade"`
	KeyType         string            `json:"key_type"`
	KeyBits         int               `json:"key_bits"`
	KeyGrade        HealthStatus      `json:"key_grade"`
	Fingerprint     string            `json:"fingerprint_sha256"`
	IsSelfSigned    bool              `json:"is_self_signed"`
	IsWildcard      bool              `json:"is_wildcard"`
	IsCA            bool              `json:"is_ca"`
	HostnameMatch   bool              `json:"hostname_match"`
	HostChecked     bool              `json:"-"`
	MissingSANs     bool              `json:"missing_sans"`
	CNOnlyMatch     bool              `json:"cn_only_match"`
	ValidityDays    int               `json:"validity_days"`
	OverallGrade    HealthStatus      `json:"overall_grade"`
	RawCert         *x509.Certificate `json:"-"`
}

// ChainAnalysis holds the assessment of the entire certificate chain.
type ChainAnalysis struct {
	Certificates                []CertAnalysis `json:"certificates"`
	ChainLength                 int            `json:"chain_length"`
	HasMissingIntermediate      bool           `json:"has_missing_intermediate"`
	HasWrongIntermediate        bool           `json:"has_wrong_intermediate"`
	HasUnnecessaryRoot          bool           `json:"has_unnecessary_root"`
	LeafOnlyMissingIntermediate bool           `json:"leaf_only_missing_intermediate"`
	NoIssuingCAInResponse       bool           `json:"no_issuing_ca_in_response"`
	ChainOrderCorrect           bool           `json:"chain_order_correct"`
	TrustStoreVerified          bool           `json:"trust_store_verified"`
	VerificationError           string         `json:"verification_error,omitempty"`
	TrustedRootName             string         `json:"trusted_root_name,omitempty"`
	TrustedRootSerial           string         `json:"trusted_root_serial,omitempty"`
	TrustedRootFingerprint      string         `json:"trusted_root_fingerprint,omitempty"`
	CustomTrustStore            bool           `json:"custom_trust_store,omitempty"`
	CustomTrustStorePath        string         `json:"custom_trust_store_path,omitempty"`
	SystemCAStorePath           string         `json:"system_ca_store_path,omitempty"`
	OverallGrade                HealthStatus   `json:"overall_grade"`
}

// DiagnosticReport is the complete output of a peep scan.
type DiagnosticReport struct {
	Target         TargetInfo        `json:"target"`
	Handshake      HandshakeAnalysis `json:"handshake"`
	Chain          ChainAnalysis     `json:"chain"`
	KeyMatch       *KeyMatchResult   `json:"key_match,omitempty"`
	CAOrigin       *CAOriginResult   `json:"ca_origin,omitempty"`
	Warnings       []Warning         `json:"warnings"`
	OverallStatus  HealthStatus      `json:"overall_status"`
	Verdicts       DualVerdict       `json:"verdicts"`
	ScanDuration   time.Duration     `json:"-"`
	Timestamp      time.Time         `json:"timestamp"`
	InternalCAMode bool              `json:"internal_ca_mode,omitempty"`
}

// MarshalJSON serializes DiagnosticReport with scan_duration_ms in milliseconds.
func (r DiagnosticReport) MarshalJSON() ([]byte, error) {
	type alias DiagnosticReport
	return json.Marshal(struct {
		alias
		ScanDurationMs int64 `json:"scan_duration_ms"`
	}{
		alias:          alias(r),
		ScanDurationMs: r.ScanDuration.Milliseconds(),
	})
}

// ScanReport wraps all results from a deep scan for JSON output.
type ScanReport struct {
	Target         TargetInfo        `json:"target"`
	Handshake      HandshakeAnalysis `json:"handshake"`
	Chain          ChainAnalysis     `json:"chain"`
	KeyMatch       *KeyMatchResult   `json:"key_match,omitempty"`
	OCSPStaple     *OCSPStapleResult `json:"ocsp_staple,omitempty"`
	OCSP           *OCSPResult       `json:"ocsp,omitempty"`
	CRL            *CRLResult        `json:"crl,omitempty"`
	CT             *CTLogResult      `json:"ct,omitempty"`
	Ciphers        *CipherEnumResult `json:"ciphers,omitempty"`
	CAOrigin       *CAOriginResult   `json:"ca_origin,omitempty"`
	Warnings       []Warning         `json:"warnings,omitempty"`
	OverallStatus  HealthStatus      `json:"overall_status"`
	Verdicts       DualVerdict       `json:"verdicts"`
	ScanDurationMs int64             `json:"scan_duration_ms"`
	Timestamp      time.Time         `json:"timestamp"`
}
