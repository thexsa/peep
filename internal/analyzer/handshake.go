package analyzer

import (
	"crypto/tls"
)

// AnalyzeHandshake grades the TLS handshake parameters.
func AnalyzeHandshake(state *tls.ConnectionState) HandshakeAnalysis {
	return AnalyzeHandshakeWithClientAuth(state, false, false, nil)
}

// AnalyzeHandshakeWithClientAuth grades the TLS handshake parameters and records
// passive ALPN and mutual-TLS CertificateRequest observations.
func AnalyzeHandshakeWithClientAuth(state *tls.ConnectionState, clientCertRequested, clientCertRequired bool, acceptableCAs []string) HandshakeAnalysis {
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

	analysis := HandshakeAnalysis{
		TLSVersion:          getTLSVersionName(state.Version),
		TLSVersionRaw:       state.Version,
		CipherSuite:         tls.CipherSuiteName(state.CipherSuite),
		CipherSuiteRaw:      state.CipherSuite,
		ALPN:                state.NegotiatedProtocol,
		ClientCertRequested: clientCertRequested,
		ClientCertRequired:  clientCertRequired,
		AcceptableCAs:       append([]string(nil), acceptableCAs...),
	}

	analysis.VersionGrade = gradeTLSVersion(state.Version)
	analysis.CipherGrade = gradeCipherSuite(state.CipherSuite)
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
	case 0x0200:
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
	case 0x0200: // SSLv2 -- ancient, completely broken
		return WrittenInCrayon
	default:
		return WrittenInCrayon
	}
}

// gradeCipherSuite grades a cipher suite by its security properties.
func gradeCipherSuite(id uint16) HealthStatus {
	name := tls.CipherSuiteName(id)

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

	// Heuristic-based grading from the name
	_ = name
	return MallCopCredentials
}
