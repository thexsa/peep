package analyzer

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// FindIssuerCert locates the certificate in chain that signed child.
// It checks chain[1] first (standard ordered chain), then searches all other
// peer certificates so out-of-order or reversed bundles still resolve the true signing CA.
func FindIssuerCert(child *x509.Certificate, chain []*x509.Certificate) *x509.Certificate {
	if child == nil || len(chain) < 2 {
		return nil
	}
	for _, candidate := range chain {
		if candidate == nil || candidate.Equal(child) {
			continue
		}
		if child.CheckSignatureFrom(candidate) == nil {
			return candidate
		}
	}
	// Fallback: match Subject DN == child.Issuer DN if signature failed (e.g. re-keyed CA)
	for _, candidate := range chain {
		if candidate != nil && !candidate.Equal(child) && sameDN(child.Issuer, candidate.Subject, child.RawIssuer, candidate.RawSubject) {
			return candidate
		}
	}
	if !chain[1].Equal(child) {
		return chain[1]
	}
	return chain[0]
}

// findLeafIndex returns the index of the end-entity leaf certificate in certs.
// For valid chains (or [Leaf, Root, Intermediate]), this is 0. For reversed bundles
// like [Intermediate, Leaf] or [Root, Intermediate, Leaf], certs[0] is a CA while
// the end-entity leaf appears later in the slice.
func findLeafIndex(certs []*x509.Certificate) int {
	if len(certs) <= 1 || certs[0] == nil || !certs[0].IsCA {
		return 0
	}
	for i := 1; i < len(certs); i++ {
		if certs[i] != nil && !certs[i].IsCA {
			return i
		}
	}
	for i := len(certs) - 1; i >= 1; i-- {
		if certs[i] != nil && !isSelfSignedCert(certs[i]) && certs[i].CheckSignatureFrom(certs[0]) == nil {
			return i
		}
	}
	return 0
}

// FindLeafCert returns the end-entity leaf *x509.Certificate from certs
// (accounting for reversed local PEM bundles where a CA was placed first).
func FindLeafCert(certs []*x509.Certificate) *x509.Certificate {
	if len(certs) == 0 {
		return nil
	}
	return certs[findLeafIndex(certs)]
}

// FindLeafAnalysis returns a pointer to the RoleLeaf CertAnalysis entry in chain.
func FindLeafAnalysis(chain ChainAnalysis) *CertAnalysis {
	for i := range chain.Certificates {
		if chain.Certificates[i].Role == RoleLeaf {
			return &chain.Certificates[i]
		}
	}
	if len(chain.Certificates) > 0 {
		return &chain.Certificates[0]
	}
	return nil
}

func certDisplayName(cert *x509.Certificate) string {
	if cert == nil {
		return "<nil>"
	}
	if cert.Subject.CommonName != "" {
		return cert.Subject.CommonName
	}
	if s := cert.Subject.String(); s != "" {
		return s
	}
	return fmt.Sprintf("serial %X", cert.SerialNumber)
}

// AnalyzeChain performs a full analysis of the certificate chain.
func AnalyzeChain(state *tls.ConnectionState, targetHost string, skipVerify bool, caBundlePath string) ChainAnalysis {
	if state == nil {
		return ChainAnalysis{OverallGrade: WrittenInCrayon}
	}
	certs := state.PeerCertificates
	totalCerts := len(certs)
	analysis := ChainAnalysis{ChainLength: totalCerts}
	leafIdx := findLeafIndex(certs)

	for i, cert := range certs {
		certAnalysis := analyzeCertWithLeafIndex(cert, i, leafIdx, totalCerts, targetHost)
		analysis.Certificates = append(analysis.Certificates, certAnalysis)
	}

	analysis.ChainOrderCorrect = leafIdx == 0 && verifyChainOrder(certs)
	analysis.HasWrongIntermediate = checkWrongIntermediateWithLeaf(certs, leafIdx)
	analysis.HasMissingIntermediate = !analysis.HasWrongIntermediate && checkMissingIntermediateWithLeaf(certs, leafIdx, analysis.ChainOrderCorrect)
	analysis.HasUnnecessaryRoot = checkUnnecessaryRootWithLeaf(certs, leafIdx)
	analysis.LeafOnlyMissingIntermediate = checkLeafOnlyMissingIntermediate(certs)

	// NoIssuingCAInResponse: true if the server sent only the leaf cert
	// or if intermediates are genuinely missing (not merely out of order).
	if (len(certs) == 1 || analysis.HasMissingIntermediate) && !analysis.HasWrongIntermediate {
		analysis.NoIssuingCAInResponse = true
	}

	if caBundlePath != "" {
		analysis.CustomTrustStore = true
		analysis.CustomTrustStorePath = caBundlePath
	} else {
		analysis.SystemCAStorePath = GetSystemCAStorePath()
	}

	if !skipVerify && totalCerts > 0 {
		var omittedWireIntermediate bool
		analysis.TrustStoreVerified, analysis.VerificationError,
			analysis.TrustedRootName, analysis.TrustedRootSerial,
			analysis.TrustedRootFingerprint, omittedWireIntermediate = verifyTrustStoreWithWireCheck(certs, targetHost, caBundlePath)
		if omittedWireIntermediate && !analysis.HasWrongIntermediate {
			analysis.HasMissingIntermediate = true
			analysis.NoIssuingCAInResponse = true
		}
	}

	analysis.OverallGrade = gradeChain(analysis)
	return analysis
}

func verifyChainOrder(certs []*x509.Certificate) bool {
	for i := 0; i < len(certs)-1; i++ {
		if !sameDN(certs[i].Issuer, certs[i+1].Subject, certs[i].RawIssuer, certs[i+1].RawSubject) {
			return false
		}
	}
	return true
}

func checkMissingIntermediate(certs []*x509.Certificate, orderCorrect bool) bool {
	return checkMissingIntermediateWithLeaf(certs, findLeafIndex(certs), orderCorrect)
}

func checkMissingIntermediateWithLeaf(certs []*x509.Certificate, leafIdx int, orderCorrect bool) bool {
	if len(certs) == 1 && !isSelfSignedCert(certs[0]) {
		return true
	}
	if len(certs) <= 1 {
		return false
	}
	if orderCorrect {
		for i := 0; i < len(certs)-1; i++ {
			if err := certs[i].CheckSignatureFrom(certs[i+1]); err != nil {
				return true
			}
		}
		return false
	}

	// Out-of-order or reversed wire/file chain: walk cryptographic signatures from
	// leafIdx upward through any presented certificate so a shuffled-but-complete
	// bundle is reported as CHAIN_WRONG_ORDER rather than falsely missing an intermediate.
	visited := make(map[int]bool)
	cur := leafIdx
	for steps := 0; steps < len(certs); steps++ {
		visited[cur] = true
		if isSelfSignedCert(certs[cur]) {
			return false
		}
		next := -1
		for j := 0; j < len(certs); j++ {
			if j == leafIdx || visited[j] {
				continue
			}
			if certs[cur].CheckSignatureFrom(certs[j]) == nil {
				next = j
				break
			}
		}
		if next == -1 {
			// Top reached; if at least one intermediate signed the leaf path, the
			// remaining link to a trusted root will be checked by verifyTrustStoreWithWireCheck.
			return cur == leafIdx
		}
		cur = next
	}
	return false
}

// checkLeafOnlyMissingIntermediate detects when the server sends only a leaf cert
// and the leaf is not self-signed.
func checkLeafOnlyMissingIntermediate(certs []*x509.Certificate) bool {
	if len(certs) != 1 {
		return false
	}
	return !isSelfSignedCert(certs[0])
}

// checkWrongIntermediate detects when the server sends an intermediate whose
// subject DN matches a child cert's issuer DN, but whose key did NOT sign it.
func checkWrongIntermediate(certs []*x509.Certificate) bool {
	return checkWrongIntermediateWithLeaf(certs, findLeafIndex(certs))
}

func checkWrongIntermediateWithLeaf(certs []*x509.Certificate, leafIdx int) bool {
	if len(certs) < 2 {
		return false
	}
	for i := 0; i < len(certs); i++ {
		child := certs[i]
		if isSelfSignedCert(child) {
			continue
		}
		matchedDN := false
		signedByAny := false
		for j := 0; j < len(certs); j++ {
			if i == j || j == leafIdx {
				continue
			}
			parent := certs[j]
			if sameDN(child.Issuer, parent.Subject, child.RawIssuer, parent.RawSubject) {
				matchedDN = true
				if child.CheckSignatureFrom(parent) == nil {
					signedByAny = true
					break
				}
			}
		}
		if matchedDN && !signedByAny {
			return true
		}
	}
	return false
}

func checkUnnecessaryRoot(certs []*x509.Certificate) bool {
	return checkUnnecessaryRootWithLeaf(certs, findLeafIndex(certs))
}

func checkUnnecessaryRootWithLeaf(certs []*x509.Certificate, leafIdx int) bool {
	if len(certs) <= 1 {
		return false
	}
	for i := 0; i < len(certs); i++ {
		if i == leafIdx {
			continue
		}
		if certs[i].IsCA && isSelfSignedCert(certs[i]) {
			return true
		}
	}
	return false
}

// verifyTrustStore checks the chain against the system trust store.
func verifyTrustStore(certs []*x509.Certificate, hostname string, caBundlePath string) (bool, string, string, string, string) {
	verified, errStr, rootName, rootSerial, rootFP, _ := verifyTrustStoreWithWireCheck(certs, hostname, caBundlePath)
	return verified, errStr, rootName, rootSerial, rootFP
}

// verifyTrustStoreWithWireCheck checks the chain against the trust store and enforces
// that every intermediate CA in the verified path was actually presented on the wire.
func verifyTrustStoreWithWireCheck(certs []*x509.Certificate, hostname string, caBundlePath string) (bool, string, string, string, string, bool) {
	if len(certs) == 0 {
		return false, "no certificates presented", "", "", "", false
	}

	if leafIdx := findLeafIndex(certs); leafIdx != 0 {
		return false, fmt.Sprintf(
			"invalid chain order: certificate at position 0 (%s) is a CA certificate, not the server leaf certificate (leaf %s is at position %d)",
			certDisplayName(certs[0]), certDisplayName(certs[leafIdx]), leafIdx,
		), "", "", "", false
	}

	if len(certs) == 1 && !isSelfSignedCert(certs[0]) {
		return false, "incomplete chain: server sent only the leaf certificate, no intermediate CA", "", "", "", true
	}

	// If certificates are in sequential DN order, enforce sequential signature verification.
	// If out of order, checkWrongIntermediate still catches re-keyed CAs while allowing
	// out-of-order error reporting when no valid wire path exists.
	if verifyChainOrder(certs) {
		for i := 0; i < len(certs)-1; i++ {
			child := certs[i]
			parent := certs[i+1]
			if err := child.CheckSignatureFrom(parent); err != nil {
				return false, fmt.Sprintf("signature verification failed at depth %d: %s did not sign %s",
					i, certDisplayName(parent), certDisplayName(child)), "", "", "", false
			}
		}
	} else if checkWrongIntermediate(certs) {
		return false, "signature verification failed: presented intermediate key does not match certificate signature", "", "", "", false
	}

	var roots *x509.CertPool
	if caBundlePath != "" {
		var err error
		roots, err = loadCABundle(caBundlePath)
		if err != nil {
			return false, fmt.Sprintf("failed to load CA bundle %q: %v", caBundlePath, err), "", "", "", false
		}
	} else {
		roots = loadSystemRootPool()
	}

	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	verifyHost := CleanHostForVerify(hostname)
	opts := x509.VerifyOptions{
		DNSName:       verifyHost,
		Intermediates: intermediates,
		Roots:         roots,
	}
	chains, err := certs[0].Verify(opts)
	if err != nil {
		return false, err.Error(), "", "", "", false
	}

	wireChain, missingIntermediate := selectWireCompleteChain(chains, certs)
	if wireChain == nil && missingIntermediate != "" {
		return false, fmt.Sprintf(
			"incomplete chain: server omitted intermediate CA %q (resolved only via OS cache/AIA; strict TLS clients will fail)",
			missingIntermediate,
		), "", "", "", true
	}

	if verifyHost != "" {
		if err := certs[0].VerifyHostname(verifyHost); err != nil {
			return false, err.Error(), "", "", "", false
		}
	} else if len(certs[0].DNSNames) == 0 && len(certs[0].IPAddresses) == 0 {
		return false, "x509: leaf certificate has no Subject Alternative Names (SANs)", "", "", "", false
	}

	var rootName, rootSerial, rootFP string
	if len(wireChain) > 0 {
		root := wireChain[len(wireChain)-1]
		rootName = root.Subject.CommonName
		if rootName == "" {
			rootName = root.Subject.String()
		}
		rootSerial = fmt.Sprintf("%X", root.SerialNumber)
		hash := sha256.Sum256(root.Raw)
		rootFP = fmt.Sprintf("%X", hash)
	}

	return true, "", rootName, rootSerial, rootFP, false
}

// selectWireCompleteChain returns the first verified chain in chains whose
// non-root intermediate certificates were all presented by the server in presentedCerts[1:].
func selectWireCompleteChain(chains [][]*x509.Certificate, presentedCerts []*x509.Certificate) ([]*x509.Certificate, string) {
	if len(chains) == 0 {
		return nil, ""
	}

	wireIntermediates := presentedCerts[1:]
	firstMissing := ""

	for _, ch := range chains {
		if len(ch) <= 2 {
			return ch, ""
		}

		allOnWire := true
		for _, inter := range ch[1 : len(ch)-1] {
			if !certInSlice(inter, wireIntermediates) {
				allOnWire = false
				if firstMissing == "" {
					firstMissing = certDisplayName(inter)
				}
				break
			}
		}
		if allOnWire {
			return ch, ""
		}
	}

	return nil, firstMissing
}

func certInSlice(target *x509.Certificate, list []*x509.Certificate) bool {
	for _, c := range list {
		if target.Equal(c) {
			return true
		}
	}
	return false
}

func gradeChain(a ChainAnalysis) HealthStatus {
	grade := MainCharacterEnergy
	for _, cert := range a.Certificates {
		grade = worst(grade, cert.OverallGrade)
	}
	if !a.ChainOrderCorrect {
		grade = worst(grade, WrittenInCrayon)
	}
	if a.HasMissingIntermediate {
		grade = worst(grade, WrittenInCrayon)
	}
	if a.HasWrongIntermediate {
		grade = worst(grade, WrittenInCrayon)
	}
	if a.LeafOnlyMissingIntermediate {
		grade = worst(grade, WrittenInCrayon)
	}
	if a.VerificationError != "" {
		grade = worst(grade, WrittenInCrayon)
	}
	return grade
}

// loadCABundle loads a CA certificate bundle from a file.
func loadCABundle(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read file: %w", err)
	}

	pool := x509.NewCertPool()
	count := 0

	ext := strings.ToLower(filepath.Ext(path))

	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		pool.AddCert(cert)
		count++
	}

	if count == 0 && (ext == ".der" || ext == ".cer" || ext == ".crt") {
		cert, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, fmt.Errorf("file contains no valid PEM or DER certificates")
		}
		pool.AddCert(cert)
		count++
	}

	if count == 0 {
		return nil, fmt.Errorf("no valid certificates found in %s", filepath.Base(path))
	}

	return pool, nil
}
