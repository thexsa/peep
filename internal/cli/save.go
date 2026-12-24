package cli

import (
	"encoding/pem"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/thexsa/peep/internal/analyzer"
	"github.com/thexsa/peep/internal/ui"
)

// saveCerts saves cert PEM file(s) from the chain using either a semantic selector
// (l/leaf, i/intermediate, r/root, c/chain, all, or empty default -> full chain)
// or a legacy 0-based numeric chain index (0, 1, 2...).
func saveCerts(chain analyzer.ChainAnalysis, host string, selector string) error {
	if len(chain.Certificates) == 0 {
		return fmt.Errorf("no certificates in chain to save")
	}

	safeHost := sanitizeHostname(host)
	sel := strings.ToLower(strings.TrimSpace(selector))

	switch sel {
	case "", "c", "chain", "all":
		return saveFullChain(chain, safeHost)
	case "l", "leaf":
		return saveLeafCert(chain, safeHost)
	case "i", "intermediate":
		return saveIntermediateCerts(chain, safeHost)
	case "r", "root":
		return saveRootCerts(chain, safeHost)
	}

	// Preserve backwards compatibility for numeric chain indices (0, 1, 2...).
	idx, err := strconv.Atoi(sel)
	if err != nil {
		return fmt.Errorf("invalid save selector %q -- use l (leaf), i (intermediate), r (root), c (chain), or a numeric index (0, 1, ...)", selector)
	}

	if idx < 0 || idx >= len(chain.Certificates) {
		return fmt.Errorf("cert index %d is out of range -- chain has %d cert(s) (0-%d)",
			idx, len(chain.Certificates), len(chain.Certificates)-1)
	}

	return saveSingleCert(chain.Certificates[idx], safeHost, idx)
}

// saveFullChain saves all certs as a single fullchain PEM file.
func saveFullChain(chain analyzer.ChainAnalysis, safeHost string) error {
	var fullChainPEM []byte

	for _, cert := range chain.Certificates {
		fullChainPEM = append(fullChainPEM, encodeCertPEM(cert)...)
	}

	fullchainFile := fmt.Sprintf("%s_fullchain.pem", safeHost)
	if err := os.WriteFile(fullchainFile, fullChainPEM, 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", fullchainFile, err)
	}

	if flagJSON {
		return nil
	}

	fmt.Println()

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("CERTIFICATES SAVED"))
	lines = append(lines, "")

	for i, cert := range chain.Certificates {
		lines = append(lines, fmt.Sprintf("  %s [%d] %s (%s)",
			ui.Theme.SuccessStyle.Render("[OK]"),
			i, certDisplayLabel(cert), cert.Role))
	}
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("  %s Full chain -> %s (%d certs)",
		ui.Theme.SuccessStyle.Render("[OK]"),
		fullchainFile,
		len(chain.Certificates)))

	fmt.Println(ui.ApplyBorder(lines, ui.CardBorder))
	return nil
}

// saveLeafCert saves the end-entity leaf certificate as <host>_leaf.pem.
func saveLeafCert(chain analyzer.ChainAnalysis, safeHost string) error {
	leafIdx := 0
	for i, c := range chain.Certificates {
		if c.Role == analyzer.RoleLeaf {
			leafIdx = i
			break
		}
	}
	cert := chain.Certificates[leafIdx]
	filename := fmt.Sprintf("%s_leaf.pem", safeHost)
	if err := os.WriteFile(filename, encodeCertPEM(cert), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", filename, err)
	}

	if flagJSON {
		return nil
	}

	fmt.Println()

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("CERTIFICATES SAVED"))
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("  %s [%d] %s -> %s (%s)",
		ui.Theme.SuccessStyle.Render("[OK]"),
		leafIdx, certDisplayLabel(cert), filename, cert.Role))

	fmt.Println(ui.ApplyBorder(lines, ui.CardBorder))
	return nil
}

// saveIntermediateCerts saves all intermediate CA certificates in order as <host>_intermediate.pem.
func saveIntermediateCerts(chain analyzer.ChainAnalysis, safeHost string) error {
	type indexedCert struct {
		idx  int
		cert analyzer.CertAnalysis
	}
	var intermediates []indexedCert
	var pemData []byte
	for i, c := range chain.Certificates {
		if c.Role == analyzer.RoleIntermediate {
			intermediates = append(intermediates, indexedCert{idx: i, cert: c})
			pemData = append(pemData, encodeCertPEM(c)...)
		}
	}

	if len(intermediates) == 0 {
		return fmt.Errorf("no intermediate CA certificate in chain to save (server sent %d cert(s) with no intermediate)", len(chain.Certificates))
	}

	filename := fmt.Sprintf("%s_intermediate.pem", safeHost)
	if err := os.WriteFile(filename, pemData, 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", filename, err)
	}

	if flagJSON {
		return nil
	}

	fmt.Println()

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("CERTIFICATES SAVED"))
	lines = append(lines, "")

	if len(intermediates) == 1 {
		ic := intermediates[0]
		lines = append(lines, fmt.Sprintf("  %s [%d] %s -> %s (%s)",
			ui.Theme.SuccessStyle.Render("[OK]"),
			ic.idx, certDisplayLabel(ic.cert), filename, ic.cert.Role))
	} else {
		for _, ic := range intermediates {
			lines = append(lines, fmt.Sprintf("  %s [%d] %s (%s)",
				ui.Theme.SuccessStyle.Render("[OK]"),
				ic.idx, certDisplayLabel(ic.cert), ic.cert.Role))
		}
		lines = append(lines, "")
		lines = append(lines, fmt.Sprintf("  %s Intermediates -> %s (%d certs)",
			ui.Theme.SuccessStyle.Render("[OK]"),
			filename,
			len(intermediates)))
	}

	fmt.Println(ui.ApplyBorder(lines, ui.CardBorder))
	return nil
}

// saveRootCerts saves root CA certificate(s) present on the wire as <host>_root.pem.
func saveRootCerts(chain analyzer.ChainAnalysis, safeHost string) error {
	type indexedCert struct {
		idx  int
		cert analyzer.CertAnalysis
	}
	var roots []indexedCert
	var pemData []byte
	for i, c := range chain.Certificates {
		if c.Role == analyzer.RoleRoot {
			roots = append(roots, indexedCert{idx: i, cert: c})
			pemData = append(pemData, encodeCertPEM(c)...)
		}
	}

	if len(roots) == 0 {
		return fmt.Errorf("no root CA certificate was sent on the wire (this is normal -- clients anchor trust in their local trust store); use '-s l', '-s i', or '-s c' instead")
	}

	filename := fmt.Sprintf("%s_root.pem", safeHost)
	if err := os.WriteFile(filename, pemData, 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", filename, err)
	}

	if flagJSON {
		return nil
	}

	fmt.Println()

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("CERTIFICATES SAVED"))
	lines = append(lines, "")

	if len(roots) == 1 {
		rc := roots[0]
		lines = append(lines, fmt.Sprintf("  %s [%d] %s -> %s (%s)",
			ui.Theme.SuccessStyle.Render("[OK]"),
			rc.idx, certDisplayLabel(rc.cert), filename, rc.cert.Role))
	} else {
		for _, rc := range roots {
			lines = append(lines, fmt.Sprintf("  %s [%d] %s (%s)",
				ui.Theme.SuccessStyle.Render("[OK]"),
				rc.idx, certDisplayLabel(rc.cert), rc.cert.Role))
		}
		lines = append(lines, "")
		lines = append(lines, fmt.Sprintf("  %s Root CAs -> %s (%d certs)",
			ui.Theme.SuccessStyle.Render("[OK]"),
			filename,
			len(roots)))
	}

	fmt.Println(ui.ApplyBorder(lines, ui.CardBorder))
	return nil
}

// saveSingleCert saves a single cert by numeric index (<host>_<idx>_<role>.pem).
func saveSingleCert(cert analyzer.CertAnalysis, safeHost string, idx int) error {
	pemData := encodeCertPEM(cert)

	filename := certFilename(safeHost, idx, cert.Role)
	if err := os.WriteFile(filename, pemData, 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", filename, err)
	}

	if flagJSON {
		return nil
	}

	fmt.Println()

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("CERTIFICATES SAVED"))
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("  %s [%d] %s -> %s (%s)",
		ui.Theme.SuccessStyle.Render("[OK]"),
		idx, certDisplayLabel(cert), filename, cert.Role))

	fmt.Println(ui.ApplyBorder(lines, ui.CardBorder))
	return nil
}

func certDisplayLabel(cert analyzer.CertAnalysis) string {
	name := ui.SanitizeUntrusted(cert.CommonName)
	if name == "" {
		name = ui.SanitizeUntrusted(cert.Subject)
	}
	return name
}

// encodeCertPEM encodes a CertAnalysis's raw cert as PEM.
func encodeCertPEM(cert analyzer.CertAnalysis) []byte {
	if cert.RawCert == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.RawCert.Raw,
	})
}

// certFilename generates a descriptive PEM filename.
// Format: <host>_<depth>_<role>.pem
func certFilename(safeHost string, depth int, role analyzer.CertRole) string {
	roleStr := strings.ToLower(role.String())
	roleStr = strings.ReplaceAll(roleStr, " ", "_")
	return fmt.Sprintf("%s_%d_%s.pem", safeHost, depth, roleStr)
}

// sanitizeHostname replaces characters that are invalid in filenames.
func sanitizeHostname(host string) string {
	replacer := strings.NewReplacer(
		":", "_",
		"/", "_",
		"\\", "_",
		"*", "_",
		"?", "_",
		"\"", "_",
		"<", "_",
		">", "_",
		"|", "_",
	)
	return replacer.Replace(host)
}
