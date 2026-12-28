package analyzer

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thexsa/peep/internal/probe"
)

func TestCipherSuiteInfoUint32JSONLossless(t *testing.T) {
	suites := []CipherSuiteInfo{
		{ID: 0x010080, Name: "SSL_CK_RC4_128_WITH_MD5", Version: "SSLv2", Secure: false, Grade: WrittenInCrayon},
		{ID: 0x0700C0, Name: "SSL_CK_DES_192_EDE3_CBC_WITH_MD5", Version: "SSLv2", Secure: false, Grade: WrittenInCrayon},
		{ID: 0x0004, Name: "TLS_RSA_WITH_RC4_128_MD5", Version: "SSLv3", Secure: false, Grade: WrittenInCrayon},
		{ID: uint32(tls.TLS_AES_256_GCM_SHA384), Name: "TLS_AES_256_GCM_SHA384", Version: "TLSv1.3", Secure: true, Grade: MainCharacterEnergy},
	}

	raw, err := json.Marshal(CipherEnumResult{SupportedSuites: suites})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	var decoded CipherEnumResult
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if len(decoded.SupportedSuites) != len(suites) {
		t.Fatalf("decoded %d suites, want %d", len(decoded.SupportedSuites), len(suites))
	}
	for i, want := range suites {
		got := decoded.SupportedSuites[i]
		if got.ID != want.ID || got.Name != want.Name || got.Version != want.Version || got.Grade != want.Grade {
			t.Errorf("suite[%d] = %+v, want %+v", i, got, want)
		}
	}
}

func TestAnalyzeHandshakeWithLegacyCipher(t *testing.T) {
	// 1. Both probe.VersionSSL20 (0x0002) and 0x0200 resolve to SSLv2 + WrittenInCrayon,
	//    and untrusted legacyCipherName strings have ANSI escape / control bytes stripped.
	for _, ver := range []uint16{probe.VersionSSL20, 0x0200} {
		hs := AnalyzeHandshakeWithLegacyCipher(
			&tls.ConnectionState{Version: ver, CipherSuite: 0},
			"SSL_CK_DES_192_EDE3_CBC_WITH_MD5\x1b[31m\x1b]52;c;abc\x07\r\n",
			false, false, nil,
		)
		if hs.TLSVersion != "SSLv2" {
			t.Errorf("ver 0x%04x: TLSVersion = %q, want SSLv2", ver, hs.TLSVersion)
		}
		if hs.CipherSuite != "SSL_CK_DES_192_EDE3_CBC_WITH_MD5" {
			t.Errorf("ver 0x%04x: sanitized CipherSuite = %q, want SSL_CK_DES_192_EDE3_CBC_WITH_MD5", ver, hs.CipherSuite)
		}
		if hs.VersionGrade != WrittenInCrayon || hs.CipherGrade != WrittenInCrayon || hs.OverallGrade != WrittenInCrayon {
			t.Errorf("ver 0x%04x: expected all grades WrittenInCrayon, got %+v", ver, hs)
		}
	}

	// 2. SSLv3 ALWAYS grades CipherGrade as WrittenInCrayon (even if cipher ID overlaps Go's tls.CipherSuites)
	//    and falls back to probe.SSLv3CipherName when tls.CipherSuiteName returns "0x...".
	hsSSL3UnknownToStd := AnalyzeHandshakeWithLegacyCipher(
		&tls.ConnectionState{Version: tls.VersionSSL30, CipherSuite: 0x0009},
		"",
		false, false, nil,
	)
	if hsSSL3UnknownToStd.TLSVersion != "SSLv3" || hsSSL3UnknownToStd.CipherSuite != "TLS_RSA_WITH_DES_CBC_SHA" {
		t.Errorf("SSLv3 0x0009 got version=%q cipher=%q, want SSLv3 / TLS_RSA_WITH_DES_CBC_SHA",
			hsSSL3UnknownToStd.TLSVersion, hsSSL3UnknownToStd.CipherSuite)
	}
	if hsSSL3UnknownToStd.CipherGrade != WrittenInCrayon || hsSSL3UnknownToStd.VersionGrade != WrittenInCrayon {
		t.Errorf("SSLv3 0x0009 expected WrittenInCrayon grades, got %+v", hsSSL3UnknownToStd)
	}

	hsSSL3Overlap := AnalyzeHandshakeWithLegacyCipher(
		&tls.ConnectionState{Version: tls.VersionSSL30, CipherSuite: tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
		"",
		false, false, nil,
	)
	if hsSSL3Overlap.CipherGrade != WrittenInCrayon {
		t.Errorf("SSLv3 with ECDHE_CBC suite must still grade CipherGrade=WrittenInCrayon, got %v", hsSSL3Overlap.CipherGrade)
	}

	// 3. TLS 1.0 with an IANA legacy cipher not in Go's stdlib (e.g., 0x0004 RC4_MD5) resolves name & grades WrittenInCrayon.
	hsTLS10Legacy := AnalyzeHandshake(&tls.ConnectionState{Version: tls.VersionTLS10, CipherSuite: 0x0004})
	if hsTLS10Legacy.CipherSuite != "TLS_RSA_WITH_RC4_128_MD5" || hsTLS10Legacy.CipherGrade != WrittenInCrayon {
		t.Errorf("TLS 1.0 0x0004 got %+v, want TLS_RSA_WITH_RC4_128_MD5 / WrittenInCrayon", hsTLS10Legacy)
	}

	// 4. Backward compatibility for TLS 1.3 via AnalyzeHandshake / AnalyzeHandshakeWithClientAuth.
	hsTLS13 := AnalyzeHandshakeWithClientAuth(
		&tls.ConnectionState{
			Version:            tls.VersionTLS13,
			CipherSuite:        tls.TLS_AES_256_GCM_SHA384,
			NegotiatedProtocol: "h2",
		},
		true, false, []string{"CN=Client CA"},
	)
	if hsTLS13.TLSVersion != "TLSv1.3" || hsTLS13.OverallGrade != MainCharacterEnergy || hsTLS13.ALPN != "h2" {
		t.Errorf("unexpected TLS 1.3 analysis: %+v", hsTLS13)
	}
}

func buildMockSSLv2ServerHello(certDER []byte, suiteSpecs []uint32) []byte {
	cipherBytes := make([]byte, 0, len(suiteSpecs)*3)
	for _, id := range suiteSpecs {
		cipherBytes = append(cipherBytes, byte(id>>16), byte(id>>8), byte(id))
	}
	connID := []byte("0123456789abcdef")

	body := make([]byte, 0, 11+len(certDER)+len(cipherBytes)+len(connID))
	body = append(body,
		0x04,       // SSL-MT-SERVER-HELLO
		0x00,       // SESSION-ID-HIT = 0
		0x01,       // CERTIFICATE-TYPE = SSL_CT_X509_CERTIFICATE
		0x00, 0x02, // SERVER-VERSION = 0x0002 (SSL 2.0)
	)
	var lens [6]byte
	binary.BigEndian.PutUint16(lens[0:2], uint16(len(certDER)))
	binary.BigEndian.PutUint16(lens[2:4], uint16(len(cipherBytes)))
	binary.BigEndian.PutUint16(lens[4:6], uint16(len(connID)))
	body = append(body, lens[:]...)
	body = append(body, certDER...)
	body = append(body, cipherBytes...)
	body = append(body, connID...)

	recLen := len(body)
	hdr := []byte{byte(0x80 | ((recLen >> 8) & 0x7f)), byte(recLen & 0xff)}
	return append(hdr, body...)
}

func buildMockSSLv3ServerHelloRecord(selectedSuite uint16) []byte {
	var shBody [38]byte
	binary.BigEndian.PutUint16(shBody[0:2], tls.VersionSSL30) // server_version = 0x0300
	for i := 2; i < 34; i++ {
		shBody[i] = byte(i)
	}
	shBody[34] = 0x00 // session_id_len = 0
	binary.BigEndian.PutUint16(shBody[35:37], selectedSuite)
	shBody[37] = 0x00 // compression_method = null

	hsMsg := make([]byte, 4+len(shBody))
	hsMsg[0] = 0x02 // ServerHello
	hsMsg[1] = 0x00
	hsMsg[2] = 0x00
	hsMsg[3] = byte(len(shBody))
	copy(hsMsg[4:], shBody[:])

	rec := make([]byte, 5+len(hsMsg))
	rec[0] = 0x16 // Handshake
	binary.BigEndian.PutUint16(rec[1:3], tls.VersionSSL30)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hsMsg)))
	copy(rec[5:], hsMsg)
	return rec
}

// parseMockSSLv3ClientHelloSuites parses a standard 5-byte TLS/SSLv3 record header +
// ClientHello body if client_version == 0x0300, returning (isSSLv3, offeredSuites, rawConsumed).
func readMockInitialFrame(c net.Conn) (isSSLv2 bool, isSSLv3 bool, offeredSSLv3Suites []uint16, raw []byte, err error) {
	var hdr2 [2]byte
	if _, err = io.ReadFull(c, hdr2[:]); err != nil {
		return false, false, nil, nil, err
	}
	raw = append(raw, hdr2[:]...)

	// 2-byte SSLv2 record header (high bit set)
	if (hdr2[0] & 0x80) != 0 {
		recLen := ((int(hdr2[0]) & 0x7f) << 8) | int(hdr2[1])
		payload := make([]byte, recLen)
		if _, err = io.ReadFull(c, payload); err != nil {
			return false, false, nil, raw, err
		}
		raw = append(raw, payload...)
		if len(payload) >= 3 && payload[0] == 0x01 && binary.BigEndian.Uint16(payload[1:3]) == probe.VersionSSL20 {
			return true, false, nil, raw, nil
		}
		return false, false, nil, raw, nil
	}

	// 5-byte SSLv3/TLS record header
	var rem3 [3]byte
	if _, err = io.ReadFull(c, rem3[:]); err != nil {
		return false, false, nil, raw, err
	}
	raw = append(raw, rem3[:]...)
	recType := hdr2[0]
	recLen := int(binary.BigEndian.Uint16(rem3[1:3]))
	if recLen <= 0 || recLen > 16384 {
		return false, false, nil, raw, nil
	}
	body := make([]byte, recLen)
	if _, err = io.ReadFull(c, body); err != nil {
		return false, false, nil, raw, err
	}
	raw = append(raw, body...)

	if recType != 0x16 || len(body) < 42 || body[0] != 0x01 {
		return false, false, nil, raw, nil
	}
	clientVer := binary.BigEndian.Uint16(body[4:6])
	if clientVer != tls.VersionSSL30 {
		return false, false, nil, raw, nil
	}
	sidLen := int(body[38])
	pos := 39 + sidLen
	if pos+2 > len(body) {
		return false, false, nil, raw, nil
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen%2 != 0 || pos+csLen > len(body) {
		return false, false, nil, raw, nil
	}
	var suites []uint16
	for off := 0; off < csLen; off += 2 {
		suites = append(suites, binary.BigEndian.Uint16(body[pos+off:pos+off+2]))
	}
	return false, true, suites, raw, nil
}

func TestEnumerateCiphersWithOptions_SSLv2OnlyMockServer(t *testing.T) {
	root, rootKey := makeParityTestCA(t, "SSLv2 Mock Root", nil, nil)
	leaf, _ := makeParityTestLeaf(t, "ssl2.example.test", []string{"127.0.0.1", "ssl2.example.test"}, root, rootKey)

	advertised := []uint32{0x010080, 0x060040, 0x0700C0}
	serverHello := buildMockSSLv2ServerHello(leaf.Raw, advertised)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	var ssl2Hits int32
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				isV2, _, _, _, rErr := readMockInitialFrame(c)
				if rErr != nil {
					return
				}
				if isV2 {
					atomic.AddInt32(&ssl2Hits, 1)
					_, _ = c.Write(serverHello)
					return
				}
				// Reject SSLv3 / TLS 1.0+ with fatal protocol_version alert
				_, _ = c.Write([]byte{0x15, 0x03, 0x00, 0x00, 0x02, 0x02, 0x46})
			}(conn)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	enum := EnumerateCiphersWithOptions("127.0.0.1", port, "ssl2.example.test", "tls", 1500*time.Millisecond)

	if atomic.LoadInt32(&ssl2Hits) != 1 {
		t.Errorf("expected single-round-trip SSLv2 enumeration (1 SSLv2 connection), got %d", ssl2Hits)
	}
	if enum.Error != "" {
		t.Fatalf("unexpected enum.Error: %q", enum.Error)
	}

	versionMap := make(map[string]TLSVersionSupport, len(enum.TLSVersions))
	for _, v := range enum.TLSVersions {
		versionMap[v.Version] = v
	}
	if !versionMap["SSLv2"].Supported || versionMap["SSLv2"].VersionID != probe.VersionSSL20 || versionMap["SSLv2"].Grade != WrittenInCrayon {
		t.Fatalf("expected SSLv2 supported + WrittenInCrayon, got %+v", versionMap["SSLv2"])
	}
	for _, other := range []string{"SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"} {
		if versionMap[other].Supported {
			t.Errorf("expected %s Supported=false on SSLv2-only server", other)
		}
	}

	if len(enum.SupportedSuites) != 3 {
		t.Fatalf("expected 3 advertised SSLv2 suites, got %d: %+v", len(enum.SupportedSuites), enum.SupportedSuites)
	}
	gotIDs := make(map[uint32]CipherSuiteInfo)
	for _, s := range enum.SupportedSuites {
		gotIDs[s.ID] = s
		if s.Version != "SSLv2" || s.Secure || s.Grade != WrittenInCrayon {
			t.Errorf("unexpected SSLv2 suite metadata: %+v", s)
		}
	}
	for _, id := range advertised {
		if _, ok := gotIDs[id]; !ok {
			t.Errorf("missing advertised 24-bit SSLv2 suite 0x%06X in %+v", id, enum.SupportedSuites)
		}
	}
}

func TestEnumerateCiphersWithOptions_SSLv3OnlyAndSSLv3PlusTLS12Deduplication(t *testing.T) {
	root, rootKey := makeParityTestCA(t, "Dual SSLv3+TLS Root", nil, nil)
	leaf, leafKey := makeParityTestLeaf(t, "dual.example.test", []string{"127.0.0.1", "dual.example.test"}, root, rootKey)

	ssl3Accepted := map[uint16]bool{
		0x0004:                                   true, // TLS_RSA_WITH_RC4_128_MD5 (SSLv3-only, not in Go crypto/tls)
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: true, // 0xC009 (supported in both SSLv3 and TLS 1.0–1.2!)
	}

	t.Run("SSLv3-only host enumerates supported SSLv3 suites accurately", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		defer ln.Close()

		go func() {
			for {
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(2 * time.Second))
					_, isV3, offered, _, rErr := readMockInitialFrame(c)
					if rErr != nil {
						return
					}
					if isV3 {
						for _, id := range offered {
							if ssl3Accepted[id] {
								_, _ = c.Write(buildMockSSLv3ServerHelloRecord(id))
								return
							}
						}
					}
					_, _ = c.Write([]byte{0x15, 0x03, 0x00, 0x00, 0x02, 0x02, 0x28})
				}(conn)
			}
		}()

		_, port, _ := net.SplitHostPort(ln.Addr().String())
		enum := EnumerateCiphersWithOptions("127.0.0.1", port, "dual.example.test", "tls", 1500*time.Millisecond)

		versionMap := make(map[string]TLSVersionSupport, len(enum.TLSVersions))
		for _, v := range enum.TLSVersions {
			versionMap[v.Version] = v
		}
		if !versionMap["SSLv3"].Supported || versionMap["SSLv3"].Grade != WrittenInCrayon {
			t.Fatalf("expected SSLv3 Supported=true + WrittenInCrayon, got %+v", versionMap["SSLv3"])
		}
		if versionMap["SSLv2"].Supported || versionMap["TLSv1.0"].Supported || versionMap["TLSv1.2"].Supported {
			t.Fatalf("expected only SSLv3 supported, got %+v", enum.TLSVersions)
		}

		if len(enum.SupportedSuites) != 2 {
			t.Fatalf("expected exactly 2 SSLv3 suites, got %d: %+v", len(enum.SupportedSuites), enum.SupportedSuites)
		}
		for _, s := range enum.SupportedSuites {
			if s.Version != "SSLv3" || s.Secure || s.Grade != WrittenInCrayon {
				t.Errorf("SSLv3-only suite %+v must have Version=SSLv3, Secure=false, Grade=WrittenInCrayon", s)
			}
		}
	})

	t.Run("SSLv3+TLS1.2 host deduplicates shared suites with SSLv3–TLSv1.2 range", func(t *testing.T) {
		tlsCert := tls.Certificate{
			Certificate: [][]byte{leaf.Raw},
			PrivateKey:  leafKey,
		}
		serverTLS := &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			},
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		defer ln.Close()

		go func() {
			for {
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(2 * time.Second))
					isV2, isV3, offered, raw, rErr := readMockInitialFrame(c)
					if rErr != nil {
						return
					}
					if isV2 {
						return
					}
					if isV3 {
						for _, id := range offered {
							if ssl3Accepted[id] {
								_, _ = c.Write(buildMockSSLv3ServerHelloRecord(id))
								return
							}
						}
						_, _ = c.Write([]byte{0x15, 0x03, 0x00, 0x00, 0x02, 0x02, 0x28})
						return
					}
					// Replay the already-read TLS 1.0+ ClientHello record into Go's tls.Server!
					replayed := &replayPrefixConn{Conn: c, r: io.MultiReader(bytes.NewReader(raw), c)}
					tlsConn := tls.Server(replayed, serverTLS)
					_ = tlsConn.Handshake()
				}(conn)
			}
		}()

		_, port, _ := net.SplitHostPort(ln.Addr().String())
		enum := EnumerateCiphersWithOptions("127.0.0.1", port, "dual.example.test", "tls", 1500*time.Millisecond)

		seenNames := make(map[string]CipherSuiteInfo)
		for _, s := range enum.SupportedSuites {
			if prev, dup := seenNames[s.Name]; dup {
				t.Fatalf("duplicate cipher suite %q in SupportedSuites: prev=%+v cur=%+v", s.Name, prev, s)
			}
			seenNames[s.Name] = s
		}

		shared, ok := seenNames["TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"]
		if !ok {
			t.Fatalf("missing shared suite TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA in %+v", enum.SupportedSuites)
		}
		if shared.Version != "SSLv3–TLSv1.2" {
			t.Errorf("shared suite Version = %q, want %q", shared.Version, "SSLv3–TLSv1.2")
		}

		ssl3Only, ok := seenNames["TLS_RSA_WITH_RC4_128_MD5"]
		if !ok {
			t.Fatalf("missing SSLv3-only suite TLS_RSA_WITH_RC4_128_MD5 in %+v", enum.SupportedSuites)
		}
		if ssl3Only.Version != "SSLv3" || ssl3Only.Grade != WrittenInCrayon {
			t.Errorf("SSLv3-only suite = %+v, want Version=SSLv3 Grade=WrittenInCrayon", ssl3Only)
		}

		tls12Only, ok := seenNames["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"]
		if !ok {
			t.Fatalf("missing TLS 1.2 GCM suite in %+v", enum.SupportedSuites)
		}
		if tls12Only.Version != "TLSv1.2" || tls12Only.Grade != MainCharacterEnergy || !tls12Only.Secure {
			t.Errorf("TLS 1.2 GCM suite = %+v, want Version=TLSv1.2 Secure=true", tls12Only)
		}
	})
}

type replayPrefixConn struct {
	net.Conn
	r io.Reader
}

func (c *replayPrefixConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
