package analyzer

import (
	"crypto/tls"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/thexsa/peep/internal/probe"
)

var handshakeAnsiEscapeRe = regexp.MustCompile(`(?:\x1b\[|\x{009b})[0-9;?]*[ -/]*[@-~]|\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])`)

func sanitizeCipherText(s string) string {
	if s == "" {
		return ""
	}
	s = handshakeAnsiEscapeRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if (r == utf8.RuneError && size == 1) || r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || !unicode.IsPrint(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// AnalyzeHandshake grades the TLS handshake parameters.
func AnalyzeHandshake(state *tls.ConnectionState) HandshakeAnalysis {
	return AnalyzeHandshakeWithLegacyCipher(state, "", false, false, nil)
}

// AnalyzeHandshakeWithClientAuth grades the TLS handshake parameters and records
// passive ALPN and mutual-TLS CertificateRequest observations.
func AnalyzeHandshakeWithClientAuth(state *tls.ConnectionState, clientCertRequested, clientCertRequired bool, acceptableCAs []string) HandshakeAnalysis {
	return AnalyzeHandshakeWithLegacyCipher(state, "", clientCertRequested, clientCertRequired, acceptableCAs)
}

// AnalyzeHandshakeWithLegacyCipher grades the SSL/TLS handshake parameters,
// resolving legacy SSLv2/SSLv3 cipher suite names and recording passive ALPN
// and mutual-TLS CertificateRequest observations.
func AnalyzeHandshakeWithLegacyCipher(state *tls.ConnectionState, legacyCipherName string, clientCertRequested, clientCertRequired bool, acceptableCAs []string) HandshakeAnalysis {
	if state == nil {
		return HandshakeAnalysis{
			TLSVersion:          "Unknown",
			CipherSuite:         "Unknown",
			ClientCertRequested: clientCertRequested,
			ClientCertRequired:  clientCertRequired,
			AcceptableCAs:       append([]string(nil), acceptableCAs...),
			VersionGrade:        WrittenInCrayon,
			CipherGrade:         WrittenInCrayon,
			OverallGrade:        WrittenInCrayon,
		}
	}

	// If a mandatory-mTLS server aborted during TLS 1.2 handshake before Go finalized
	// ConnectionState.Version/CipherSuite, do not misgrade partial 0 values as SSLv2/broken cipher.
	if clientCertRequired && state.Version == 0 {
		return HandshakeAnalysis{
			TLSVersion:          "Unknown (aborted for mTLS)",
			CipherSuite:         "Unknown (aborted for mTLS)",
			ALPN:                state.NegotiatedProtocol,
			ClientCertRequested: clientCertRequested,
			ClientCertRequired:  clientCertRequired,
			AcceptableCAs:       append([]string(nil), acceptableCAs...),
			VersionGrade:        MainCharacterEnergy,
			CipherGrade:         MainCharacterEnergy,
			OverallGrade:        MainCharacterEnergy,
		}
	}

	cleanLegacy := sanitizeCipherText(legacyCipherName)
	cipherName := cleanLegacy
	if cipherName == "" {
		cipherName = tls.CipherSuiteName(state.CipherSuite)
		if strings.HasPrefix(cipherName, "0x") {
			if resolved := sanitizeCipherText(probe.SSLv3CipherName(state.CipherSuite)); resolved != "" {
				cipherName = resolved
			}
		}
	}

	analysis := HandshakeAnalysis{
		TLSVersion:          getTLSVersionName(state.Version),
		TLSVersionRaw:       state.Version,
		CipherSuite:         cipherName,
		CipherSuiteRaw:      state.CipherSuite,
		ALPN:                state.NegotiatedProtocol,
		ClientCertRequested: clientCertRequested,
		ClientCertRequired:  clientCertRequired,
		AcceptableCAs:       append([]string(nil), acceptableCAs...),
	}

	analysis.VersionGrade = gradeTLSVersion(state.Version)
	analysis.CipherGrade = gradeCipherSuiteWithContext(state.Version, state.CipherSuite, cipherName, cleanLegacy != "")
	analysis.OverallGrade = worstOf(analysis.VersionGrade, analysis.CipherGrade)

	return analysis
}

// OfflineFileHandshake returns a neutral HandshakeAnalysis placeholder for offline
// local PEM/DER certificate inspection (where no live TLS handshake took place).
func OfflineFileHandshake(format string) HandshakeAnalysis {
	label := "N/A (offline file)"
	if format != "" {
		label = "N/A (offline " + format + " file)"
	}
	return HandshakeAnalysis{
		TLSVersion:   label,
		CipherSuite:  label,
		VersionGrade: MainCharacterEnergy,
		CipherGrade:  MainCharacterEnergy,
		OverallGrade: MainCharacterEnergy,
	}
}

func getTLSVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	case tls.VersionSSL30:
		return "SSLv3"
	case probe.VersionSSL20, 0x0200:
		return "SSLv2"
	default:
		return "Unknown"
	}
}

func gradeTLSVersion(v uint16) HealthStatus {
	switch v {
	case tls.VersionTLS13:
		return MainCharacterEnergy
	case tls.VersionTLS12:
		return MainCharacterEnergy
	case tls.VersionTLS11:
		return WrittenInCrayon
	case tls.VersionTLS10:
		return WrittenInCrayon
	case tls.VersionSSL30: // SSLv3 -- POODLE vulnerable
		return WrittenInCrayon
	case probe.VersionSSL20, 0x0200: // SSLv2 -- ancient, completely broken
		return WrittenInCrayon
	default:
		return WrittenInCrayon
	}
}

func isLegacyInsecureCipherName(name string) bool {
	upper := strings.ToUpper(name)
	if strings.HasPrefix(upper, "SSL_") || strings.HasPrefix(upper, "SSL2_") || strings.Contains(upper, "SSL_CK_") {
		return true
	}
	for _, tok := range []string{"EXPORT", "NULL", "ANON", "_ADH_", "_AECDH_", "RC4", "RC2", "IDEA", "DES", "MD5", "CBC"} {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

func gradeCipherSuiteWithContext(version, id uint16, cipherName string, explicitLegacy bool) HealthStatus {
	if version == tls.VersionSSL30 || version == probe.VersionSSL20 || version == 0x0200 {
		return WrittenInCrayon
	}
	if explicitLegacy && isLegacyInsecureCipherName(cipherName) {
		return WrittenInCrayon
	}
	base := gradeCipherSuite(id)
	if base == MallCopCredentials && isLegacyInsecureCipherName(cipherName) {
		return WrittenInCrayon
	}
	return base
}

// gradeCipherSuite grades a cipher suite by its security properties.
func gradeCipherSuite(id uint16) HealthStatus {
	// Check against known secure suites first
	for _, suite := range tls.CipherSuites() {
		if suite.ID == id {
			return MainCharacterEnergy
		}
	}

	// Check insecure suites
	for _, suite := range tls.InsecureCipherSuites() {
		if suite.ID == id {
			return WrittenInCrayon
		}
	}

	return MallCopCredentials
}
