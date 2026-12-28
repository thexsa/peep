package analyzer

import (
	"crypto/tls"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/thexsa/peep/internal/probe"
)

// CipherEnumResult holds the results of cipher suite enumeration.
type CipherEnumResult struct {
	SupportedSuites []CipherSuiteInfo   `json:"supported_suites,omitempty"`
	TLSVersions     []TLSVersionSupport `json:"tls_versions,omitempty"`
	Error           string              `json:"error,omitempty"`
}

// CipherSuiteInfo describes a single supported cipher suite.
// ID is uint32 so both 16-bit TLS/SSLv3 IANA IDs and 24-bit SSLv2 cipher specs
// (0x010080..0x0700C0) serialize losslessly as JSON integers without truncation.
type CipherSuiteInfo struct {
	ID      uint32       `json:"id"`
	Name    string       `json:"name"`
	Version string       `json:"version"`
	Secure  bool         `json:"secure"`
	Grade   HealthStatus `json:"grade"`
}

// TLSVersionSupport describes whether a specific TLS version is supported.
type TLSVersionSupport struct {
	Version   string       `json:"version"`
	VersionID uint16       `json:"version_id"`
	Supported bool         `json:"supported"`
	Grade     HealthStatus `json:"grade"`
}

// EnumerateCiphers probes the target using automatic port-based protocol detection
// to determine which TLS versions and cipher suites are supported.
func EnumerateCiphers(host, port string, timeout time.Duration) CipherEnumResult {
	return EnumerateCiphersWithProto(host, port, "", timeout)
}

// EnumerateCiphersWithProto probes the target using the given protocol strategy
// to determine supported TLS versions and cipher suites.
func EnumerateCiphersWithProto(host, port, proto string, timeout time.Duration) CipherEnumResult {
	return EnumerateCiphersWithOptions(host, port, host, proto, timeout)
}

// EnumerateCiphersWithOptions probes dialHost:dialPort using sniHost for TLS SNI
// and virtual-host negotiation across the given protocol strategy.
func EnumerateCiphersWithOptions(dialHost, dialPort, sniHost, proto string, timeout time.Duration) CipherEnumResult {
	if strings.TrimSpace(sniHost) == "" {
		sniHost = dialHost
	}
	result := CipherEnumResult{}

	probeOpts := probe.ProbeOptions{
		Host:    dialHost,
		Port:    dialPort,
		SNI:     sniHost,
		Timeout: timeout,
		Proto:   proto,
	}

	var firstTransportErr string
	anySupportedVersion := false

	// 1. Probe SSLv2 (single round-trip returns both protocol support and all advertised 24-bit suites).
	var ssl2Suites []CipherSuiteInfo
	ssl2Res, ssl2Err := probe.ProbeSSLv2(probeOpts)
	ssl2Supported := ssl2Res != nil && ssl2Res.Supported
	if ssl2Supported {
		anySupportedVersion = true
		seenSSL2 := make(map[uint32]bool, len(ssl2Res.AdvertisedSuites))
		for _, s := range ssl2Res.AdvertisedSuites {
			if seenSSL2[s.ID] {
				continue
			}
			seenSSL2[s.ID] = true
			name := sanitizeCipherText(s.Name)
			if name == "" {
				name = probe.SSLv2CipherName(s.ID)
			}
			ssl2Suites = append(ssl2Suites, CipherSuiteInfo{
				ID:      s.ID,
				Name:    name,
				Version: "SSLv2",
				Secure:  false,
				Grade:   WrittenInCrayon,
			})
		}
		if len(ssl2Suites) == 0 && ssl2Res.NegotiatedSuite.ID != 0 {
			name := sanitizeCipherText(ssl2Res.NegotiatedSuite.Name)
			if name == "" {
				name = probe.SSLv2CipherName(ssl2Res.NegotiatedSuite.ID)
			}
			ssl2Suites = append(ssl2Suites, CipherSuiteInfo{
				ID:      ssl2Res.NegotiatedSuite.ID,
				Name:    name,
				Version: "SSLv2",
				Secure:  false,
				Grade:   WrittenInCrayon,
			})
		}
	} else if firstTransportErr == "" && isTransportDialError(ssl2Err) {
		firstTransportErr = ssl2Err.Error()
	}
	result.TLSVersions = append(result.TLSVersions, TLSVersionSupport{
		Version:   "SSLv2",
		VersionID: probe.VersionSSL20,
		Supported: ssl2Supported,
		Grade:     WrittenInCrayon,
	})

	// 2. Probe SSLv3.
	ssl3Res, ssl3Err := probe.ProbeSSLv3(probeOpts, nil, false)
	ssl3Supported := ssl3Res != nil && ssl3Res.Supported
	if ssl3Supported {
		anySupportedVersion = true
	} else if firstTransportErr == "" && isTransportDialError(ssl3Err) {
		firstTransportErr = ssl3Err.Error()
	}
	result.TLSVersions = append(result.TLSVersions, TLSVersionSupport{
		Version:   "SSLv3",
		VersionID: tls.VersionSSL30,
		Supported: ssl3Supported,
		Grade:     WrittenInCrayon,
	})

	// 3. Probe TLS 1.0–1.3 via Go crypto/tls.
	versions := []struct {
		id   uint16
		name string
	}{
		{tls.VersionTLS10, "TLSv1.0"},
		{tls.VersionTLS11, "TLSv1.1"},
		{tls.VersionTLS12, "TLSv1.2"},
		{tls.VersionTLS13, "TLSv1.3"},
	}

	var minPre13, maxPre13 uint16

	for _, v := range versions {
		supported, probeErr := testTLSVersion(dialHost, dialPort, sniHost, proto, v.id, timeout)
		if supported {
			anySupportedVersion = true
			if v.id <= tls.VersionTLS12 {
				if minPre13 == 0 || v.id < minPre13 {
					minPre13 = v.id
				}
				if v.id > maxPre13 {
					maxPre13 = v.id
				}
			}
		} else if firstTransportErr == "" && isTransportDialError(probeErr) {
			firstTransportErr = probeErr.Error()
		}
		grade := gradeTLSVersion(v.id)
		result.TLSVersions = append(result.TLSVersions, TLSVersionSupport{
			Version:   v.name,
			VersionID: v.id,
			Supported: supported,
			Grade:     grade,
		})
	}

	if minPre13 != 0 {
		var suiteTransportErr string
		result.SupportedSuites, suiteTransportErr = enumeratePreTLS13Ciphers(dialHost, dialPort, sniHost, proto, minPre13, maxPre13, timeout)
		if firstTransportErr == "" && suiteTransportErr != "" {
			firstTransportErr = suiteTransportErr
		}
	}

	// Enumerate individual SSLv3 cipher suites when SSLv3 is supported, deduplicating
	// any 16-bit suite already discovered in TLS 1.0–1.2 by widening its Version range.
	if ssl3Supported {
		existingByID := make(map[uint32]int, len(result.SupportedSuites))
		existingByName := make(map[string]int, len(result.SupportedSuites))
		for idx, existing := range result.SupportedSuites {
			existingByID[existing.ID] = idx
			existingByName[existing.Name] = idx
		}

		for _, s := range probe.LegacySSLv3CipherSuites() {
			if s.ID > math.MaxUint16 {
				continue
			}
			suiteID := uint16(s.ID)
			res, err := probe.ProbeSSLv3(probeOpts, []uint16{suiteID}, false)
			if res != nil && res.Supported && (res.NegotiatedSuite.ID == 0 || res.NegotiatedSuite.ID == uint32(suiteID)) {
				name := sanitizeCipherText(s.Name)
				if name == "" {
					name = probe.SSLv3CipherName(suiteID)
				}
				if idx, ok := existingByID[uint32(suiteID)]; ok {
					result.SupportedSuites[idx].Version = mergeSSLv3VersionRange(result.SupportedSuites[idx].Version)
					continue
				}
				if idx, ok := existingByName[name]; ok {
					result.SupportedSuites[idx].Version = mergeSSLv3VersionRange(result.SupportedSuites[idx].Version)
					continue
				}
				newIdx := len(result.SupportedSuites)
				result.SupportedSuites = append(result.SupportedSuites, CipherSuiteInfo{
					ID:      uint32(suiteID),
					Name:    name,
					Version: "SSLv3",
					Secure:  false,
					Grade:   WrittenInCrayon,
				})
				existingByID[uint32(suiteID)] = newIdx
				existingByName[name] = newIdx
			} else if firstTransportErr == "" && isTransportDialError(err) {
				firstTransportErr = err.Error()
			}
		}
	}

	if len(ssl2Suites) > 0 {
		result.SupportedSuites = append(result.SupportedSuites, ssl2Suites...)
	}

	for _, v := range result.TLSVersions {
		if v.VersionID == tls.VersionTLS13 && v.Supported {
			tls13Suites := getTLS13Suites()
			result.SupportedSuites = append(result.SupportedSuites, tls13Suites...)
			break
		}
	}

	if !anySupportedVersion && len(result.SupportedSuites) == 0 && firstTransportErr != "" {
		result.Error = firstTransportErr
	}

	sort.Slice(result.SupportedSuites, func(i, j int) bool {
		if result.SupportedSuites[i].Grade != result.SupportedSuites[j].Grade {
			return result.SupportedSuites[i].Grade > result.SupportedSuites[j].Grade
		}
		return result.SupportedSuites[i].Name < result.SupportedSuites[j].Name
	})

	return result
}

func isTransportDialError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, pat := range []string{
		"dial tcp",
		"tcp connection",
		"connection refused",
		"operation not permitted",
		"no route to host",
		"network is unreachable",
		"no such host",
		"i/o timeout",
	} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

func suiteSupportsRange(versions []uint16, minVer, maxVer uint16) bool {
	for _, v := range versions {
		if v >= minVer && v <= maxVer {
			return true
		}
	}
	return false
}

func testTLSVersion(dialHost, dialPort, sniHost, proto string, version uint16, timeout time.Duration) (bool, error) {
	conf := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         probe.CleanHostForSNI(sniHost),
		MinVersion:         version,
		MaxVersion:         version,
	}
	if version <= tls.VersionTLS12 {
		var suites []uint16
		for _, s := range tls.CipherSuites() {
			if suiteSupportsRange(s.SupportedVersions, version, version) {
				suites = append(suites, s.ID)
			}
		}
		for _, s := range tls.InsecureCipherSuites() {
			if suiteSupportsRange(s.SupportedVersions, version, version) {
				suites = append(suites, s.ID)
			}
		}
		conf.CipherSuites = suites
	}

	err := probe.TestHandshake(probe.ProbeOptions{
		Host:      dialHost,
		Port:      dialPort,
		SNI:       sniHost,
		Timeout:   timeout,
		Proto:     proto,
		TLSConfig: conf,
	})
	return err == nil, err
}

func enumeratePreTLS13Ciphers(dialHost, dialPort, sniHost, proto string, minVer, maxVer uint16, timeout time.Duration) ([]CipherSuiteInfo, string) {
	var supported []CipherSuiteInfo
	var firstTransportErr string

	for _, suite := range tls.CipherSuites() {
		if !suiteSupportsRange(suite.SupportedVersions, minVer, maxVer) {
			continue
		}
		ok, err := testCipherSuite(dialHost, dialPort, sniHost, proto, suite.ID, minVer, maxVer, timeout)
		if ok {
			supported = append(supported, CipherSuiteInfo{
				ID:      uint32(suite.ID),
				Name:    suite.Name,
				Version: formatSuiteVersions(suite.SupportedVersions),
				Secure:  true,
				Grade:   MainCharacterEnergy,
			})
		} else if firstTransportErr == "" && isTransportDialError(err) {
			firstTransportErr = err.Error()
		}
	}

	for _, suite := range tls.InsecureCipherSuites() {
		if !suiteSupportsRange(suite.SupportedVersions, minVer, maxVer) {
			continue
		}
		ok, err := testCipherSuite(dialHost, dialPort, sniHost, proto, suite.ID, minVer, maxVer, timeout)
		if ok {
			supported = append(supported, CipherSuiteInfo{
				ID:      uint32(suite.ID),
				Name:    suite.Name,
				Version: formatSuiteVersions(suite.SupportedVersions),
				Secure:  false,
				Grade:   WrittenInCrayon,
			})
		} else if firstTransportErr == "" && isTransportDialError(err) {
			firstTransportErr = err.Error()
		}
	}

	return supported, firstTransportErr
}

func testCipherSuite(dialHost, dialPort, sniHost, proto string, suiteID, minVer, maxVer uint16, timeout time.Duration) (bool, error) {
	conf := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         probe.CleanHostForSNI(sniHost),
		MinVersion:         minVer,
		MaxVersion:         maxVer,
		CipherSuites:       []uint16{suiteID},
	}

	err := probe.TestHandshake(probe.ProbeOptions{
		Host:      dialHost,
		Port:      dialPort,
		SNI:       sniHost,
		Timeout:   timeout,
		Proto:     proto,
		TLSConfig: conf,
	})
	return err == nil, err
}

func getTLS13Suites() []CipherSuiteInfo {
	return []CipherSuiteInfo{
		{ID: uint32(tls.TLS_AES_128_GCM_SHA256), Name: "TLS_AES_128_GCM_SHA256", Version: "TLSv1.3", Secure: true, Grade: MainCharacterEnergy},
		{ID: uint32(tls.TLS_AES_256_GCM_SHA384), Name: "TLS_AES_256_GCM_SHA384", Version: "TLSv1.3", Secure: true, Grade: MainCharacterEnergy},
		{ID: uint32(tls.TLS_CHACHA20_POLY1305_SHA256), Name: "TLS_CHACHA20_POLY1305_SHA256", Version: "TLSv1.3", Secure: true, Grade: MainCharacterEnergy},
	}
}

func formatSuiteVersions(versions []uint16) string {
	var names []string
	for _, v := range versions {
		names = append(names, getTLSVersionName(v))
	}
	if len(names) == 0 {
		return "Unknown"
	}
	result := names[0]
	if len(names) > 1 {
		result = fmt.Sprintf("%s–%s", names[0], names[len(names)-1])
	}
	return result
}

func mergeSSLv3VersionRange(existing string) string {
	if existing == "" || existing == "SSLv3" || existing == "Unknown" {
		return "SSLv3"
	}
	if strings.HasPrefix(existing, "SSLv3–") {
		return existing
	}
	if parts := strings.Split(existing, "–"); len(parts) > 1 {
		return fmt.Sprintf("SSLv3–%s", parts[len(parts)-1])
	}
	return fmt.Sprintf("SSLv3–%s", existing)
}
