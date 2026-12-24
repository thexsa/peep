package dns

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDNSNameEncodeDecodeAndCompression(t *testing.T) {
	wire, err := encodeDNSName("_acme-challenge.app.example.com.")
	if err != nil {
		t.Fatalf("encodeDNSName failed: %v", err)
	}
	got, next, err := decodeDNSName(wire, 0)
	if err != nil {
		t.Fatalf("decodeDNSName failed: %v", err)
	}
	if got != "_acme-challenge.app.example.com." || next != len(wire) {
		t.Fatalf("decoded = (%q, %d), want (_acme-challenge.app.example.com., %d)", got, next, len(wire))
	}

	// Build a synthetic wire message with chained compression pointers:
	// offset 12: "example.com."
	// offset 25: "sub." + ptr(12)
	// offset 31: "_acme-challenge." + ptr(25)
	msg := make([]byte, 12)
	base, _ := encodeDNSName("example.com.")
	msg = append(msg, base...) // offset 12..24 (len 13)
	offSub := len(msg)
	msg = append(msg, 3, 's', 'u', 'b', 0xC0, 12)
	offChallenge := len(msg)
	msg = append(msg, 15)
	msg = append(msg, "_acme-challenge"...)
	msg = append(msg, 0xC0, byte(offSub))

	decoded, nextOff, err := decodeDNSName(msg, offChallenge)
	if err != nil {
		t.Fatalf("decodeDNSName compressed failed: %v", err)
	}
	if decoded != "_acme-challenge.sub.example.com." {
		t.Fatalf("decoded compressed = %q, want _acme-challenge.sub.example.com.", decoded)
	}
	if nextOff != len(msg) {
		t.Fatalf("nextOff = %d, want %d", nextOff, len(msg))
	}

	// Self-referential compression pointer loop must be rejected safely.
	loopMsg := make([]byte, 14)
	loopMsg[12] = 0xC0
	loopMsg[13] = 12
	if _, _, err := decodeDNSName(loopMsg, 12); err == nil {
		t.Fatal("expected error for self-referential compression pointer")
	}

	// Two-node compression pointer cycle must be rejected safely.
	cycleMsg := make([]byte, 16)
	cycleMsg[12], cycleMsg[13] = 0xC0, 14
	cycleMsg[14], cycleMsg[15] = 0xC0, 12
	if _, _, err := decodeDNSName(cycleMsg, 12); err == nil {
		t.Fatal("expected error for compression pointer cycle")
	}
}

// mockDNSServer is an in-process UDP + TCP DNS server supporting TXT, CNAME, SOA,
// TC=1 truncation simulation, and RFC 2136 UPDATE + RFC 8945 TSIG HMAC verification.
type mockDNSServer struct {
	udpConn  *net.UDPConn
	tcpLn    *net.TCPListener
	addr     string
	stopOnce sync.Once
	stopped  chan struct{}

	mu              sync.Mutex
	txtRecords      map[string][]string
	cnameRecords    map[string]string
	soaZones        map[string]bool
	authoritySOA    map[string]string
	truncateUDPFor  map[string]bool
	txtPollCounts   map[string]int
	delayedTXT      map[string]struct{ after int; val string }
	tsigKeyName          string
	tsigKeyBytes         []byte
	requireTSIG          bool
	forcedRcode          uint16
	forcedTSIGError      uint16
	omitResponseTSIG     bool
	downgradeResponseAlg string
	overrideRespOrigID   uint16
	extraTrailingRR      bool
	cnameNXDomain        map[string]bool
	lastUpdateOp         string
	updatesCount         int
}

func startMockDNSServer(t *testing.T) *mockDNSServer {
	t.Helper()

	// Bind TCP first on ephemeral port, then bind UDP on the same port.
	// Retry a few times in case that UDP port is briefly busy.
	var tcpLn *net.TCPListener
	var udpConn *net.UDPConn
	var err error
	for i := 0; i < 10; i++ {
		tcpLn, err = net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("listen tcp: %v", err)
		}
		port := tcpLn.Addr().(*net.TCPAddr).Port
		udpConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
		if err == nil {
			break
		}
		_ = tcpLn.Close()
	}
	if err != nil {
		t.Fatalf("failed to bind matching UDP/TCP mock DNS port: %v", err)
	}

	s := &mockDNSServer{
		udpConn:        udpConn,
		tcpLn:          tcpLn,
		addr:           tcpLn.Addr().String(),
		stopped:        make(chan struct{}),
		txtRecords:     make(map[string][]string),
		cnameRecords:   make(map[string]string),
		soaZones:       make(map[string]bool),
		authoritySOA:   make(map[string]string),
		truncateUDPFor: make(map[string]bool),
		txtPollCounts:  make(map[string]int),
		delayedTXT:     make(map[string]struct{ after int; val string }),
		cnameNXDomain:  make(map[string]bool),
	}

	go s.serveUDP()
	go s.serveTCP()
	t.Cleanup(s.Close)
	return s
}

func (s *mockDNSServer) Close() {
	s.stopOnce.Do(func() {
		close(s.stopped)
		_ = s.udpConn.Close()
		_ = s.tcpLn.Close()
	})
}

func (s *mockDNSServer) serveUDP() {
	buf := make([]byte, 4096)
	for {
		n, raddr, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req := make([]byte, n)
		copy(req, buf[:n])
		resp := s.handlePacket(req, false)
		if len(resp) > 0 {
			_, _ = s.udpConn.WriteToUDP(resp, raddr)
		}
	}
}

func (s *mockDNSServer) serveTCP() {
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			reqLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			req := make([]byte, reqLen)
			if _, err := io.ReadFull(c, req); err != nil {
				return
			}
			resp := s.handlePacket(req, true)
			if len(resp) > 0 {
				frame := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
				copy(frame[2:], resp)
				_, _ = c.Write(frame)
			}
		}(conn)
	}
}

func (s *mockDNSServer) handlePacket(wire []byte, isTCP bool) []byte {
	msg, err := parseDNSMessage(wire)
	if err != nil {
		return nil
	}
	opcode := (msg.Flags >> 11) & 0x0F
	if opcode == OpcodeUpdate {
		return s.handleUpdate(wire, msg)
	}
	return s.handleQuery(msg, isTCP)
}

func (s *mockDNSServer) handleQuery(req *dnsMessage, isTCP bool) []byte {
	if len(req.Questions) == 0 {
		return nil
	}
	q := req.Questions[0]
	qname := CanonicalFQDN(q.Name)

	s.mu.Lock()
	defer s.mu.Unlock()

	if !isTCP && s.truncateUDPFor[qname] {
		// Return truncated UDP response with TC=1 to trigger TCP fallback.
		qwire, _ := encodeDNSName(qname)
		resp := make([]byte, 12)
		binary.BigEndian.PutUint16(resp[0:2], req.ID)
		binary.BigEndian.PutUint16(resp[2:4], 0x8380) // QR=1, TC=1, RD=1, RA=1
		binary.BigEndian.PutUint16(resp[4:6], 1)
		resp = append(resp, qwire...)
		resp = binary.BigEndian.AppendUint16(resp, q.Type)
		resp = binary.BigEndian.AppendUint16(resp, q.Class)
		return resp
	}

	var answers []byte
	var anCount uint16
	var authority []byte
	var nsCount uint16
	rcode := RcodeNoError

	qwire, _ := encodeDNSName(qname)

	switch q.Type {
	case TypeTXT:
		s.txtPollCounts[qname]++
		if d, ok := s.delayedTXT[qname]; ok && s.txtPollCounts[qname] >= d.after {
			if !containsString(s.txtRecords[qname], d.val) {
				s.txtRecords[qname] = append(s.txtRecords[qname], d.val)
			}
		}
		vals := s.txtRecords[qname]
		if len(vals) == 0 {
			rcode = RcodeNXDomain
		} else {
			for _, v := range vals {
				rdata := encodeTXTRData(v)
				// Use compression pointer 0xC00C pointing to question QNAME at offset 12.
				answers = append(answers, 0xC0, 0x0C)
				answers = binary.BigEndian.AppendUint16(answers, TypeTXT)
				answers = binary.BigEndian.AppendUint16(answers, ClassIN)
				answers = binary.BigEndian.AppendUint32(answers, 60)
				answers = binary.BigEndian.AppendUint16(answers, uint16(len(rdata)))
				answers = append(answers, rdata...)
				anCount++
			}
		}

	case TypeCNAME:
		if target, ok := s.cnameRecords[qname]; ok {
			tWire, _ := encodeDNSName(target)
			answers = append(answers, 0xC0, 0x0C)
			answers = binary.BigEndian.AppendUint16(answers, TypeCNAME)
			answers = binary.BigEndian.AppendUint16(answers, ClassIN)
			answers = binary.BigEndian.AppendUint32(answers, 60)
			answers = binary.BigEndian.AppendUint16(answers, uint16(len(tWire)))
			answers = append(answers, tWire...)
			anCount++
			if s.cnameNXDomain[qname] {
				rcode = RcodeNXDomain
			}
		} else {
			rcode = RcodeNXDomain
		}

	case TypeSOA:
		if s.soaZones[qname] {
			soaRData := buildDummySOARData(qname)
			answers = append(answers, 0xC0, 0x0C)
			answers = binary.BigEndian.AppendUint16(answers, TypeSOA)
			answers = binary.BigEndian.AppendUint16(answers, ClassIN)
			answers = binary.BigEndian.AppendUint32(answers, 300)
			answers = binary.BigEndian.AppendUint16(answers, uint16(len(soaRData)))
			answers = append(answers, soaRData...)
			anCount++
		} else if authZone, ok := s.authoritySOA[qname]; ok {
			zWire, _ := encodeDNSName(authZone)
			soaRData := buildDummySOARData(authZone)
			authority = append(authority, zWire...)
			authority = binary.BigEndian.AppendUint16(authority, TypeSOA)
			authority = binary.BigEndian.AppendUint16(authority, ClassIN)
			authority = binary.BigEndian.AppendUint32(authority, 300)
			authority = binary.BigEndian.AppendUint16(authority, uint16(len(soaRData)))
			authority = append(authority, soaRData...)
			nsCount++
		} else {
			rcode = RcodeNXDomain
		}
	}

	resp := make([]byte, 12)
	binary.BigEndian.PutUint16(resp[0:2], req.ID)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180|rcode)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], anCount)
	binary.BigEndian.PutUint16(resp[8:10], nsCount)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	resp = append(resp, qwire...)
	resp = binary.BigEndian.AppendUint16(resp, q.Type)
	resp = binary.BigEndian.AppendUint16(resp, q.Class)
	resp = append(resp, answers...)
	resp = append(resp, authority...)
	return resp
}

func buildDummySOARData(zone string) []byte {
	mname, _ := encodeDNSName("ns1." + zone)
	rname, _ := encodeDNSName("hostmaster." + zone)
	out := append(mname, rname...)
	for i := 0; i < 5; i++ {
		out = binary.BigEndian.AppendUint32(out, 3600)
	}
	return out
}

func (s *mockDNSServer) handleUpdate(wire []byte, req *dnsMessage) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.forcedRcode != 0 || s.forcedTSIGError != 0 {
		return s.buildUpdateResponse(req.ID, s.forcedRcode, s.forcedTSIGError, nil, "", "")
	}

	var reqMAC []byte
	var reqAlg string
	hasTSIG := len(req.Additional) > 0 && req.Additional[len(req.Additional)-1].Type == TypeTSIG
	if s.requireTSIG || hasTSIG {
		tsigErr, mac, err := VerifyTSIGRequest(wire, s.tsigKeyName, s.tsigKeyBytes, time.Now().UTC())
		if err != nil {
			return s.buildUpdateResponse(req.ID, RcodeNotAuth, tsigErr, nil, "", "")
		}
		reqMAC = mac
		parsed, _ := parseTSIGRData(req.Additional[len(req.Additional)-1].RData)
		reqAlg = parsed.Algorithm
	}

	for _, rr := range req.Authority { // Authority section holds Update RRs in RFC 2136.
		if rr.Type != TypeTXT {
			continue
		}
		val, err := decodeTXTRData(rr.RData)
		if err != nil {
			return s.buildUpdateResponse(req.ID, RcodeFormErr, 0, nil, "", "")
		}
		name := CanonicalFQDN(rr.Name)
		switch rr.Class {
		case ClassIN:
			s.txtRecords[name] = append(s.txtRecords[name], val)
			s.lastUpdateOp = "add"
			s.updatesCount++
		case ClassNONE:
			existing := s.txtRecords[name]
			filtered := make([]string, 0, len(existing))
			for _, cur := range existing {
				if cur != val {
					filtered = append(filtered, cur)
				}
			}
			s.txtRecords[name] = filtered
			s.lastUpdateOp = "delete"
			s.updatesCount++
		}
	}

	return s.buildUpdateResponse(req.ID, RcodeNoError, 0, reqMAC, s.tsigKeyName, reqAlg)
}

func (s *mockDNSServer) buildUpdateResponse(id, rcode, tsigErr uint16, reqMAC []byte, keyName, alg string) []byte {
	resp := make([]byte, 12)
	binary.BigEndian.PutUint16(resp[0:2], id)
	binary.BigEndian.PutUint16(resp[2:4], 0x8000|(OpcodeUpdate<<11)|rcode)

	if tsigErr != 0 {
		// Attach unsigned TSIG error RR per RFC 8945.
		keyWire, _ := encodeDNSName(CanonicalFQDN("bad-key."))
		if s.tsigKeyName != "" {
			keyWire, _ = encodeDNSName(CanonicalFQDN(s.tsigKeyName))
		}
		algWire, _ := encodeDNSName("hmac-sha256.")
		rdata := encodeTSIGRData(algWire, uint64(time.Now().UTC().Unix()), defaultTSIGFudge, nil, id, tsigErr, nil)
		binary.BigEndian.PutUint16(resp[10:12], 1)
		resp = append(resp, keyWire...)
		resp = binary.BigEndian.AppendUint16(resp, TypeTSIG)
		resp = binary.BigEndian.AppendUint16(resp, ClassANY)
		resp = binary.BigEndian.AppendUint32(resp, 0)
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
		resp = append(resp, rdata...)
		return resp
	}

	if len(reqMAC) > 0 && len(s.tsigKeyBytes) > 0 && !s.omitResponseTSIG {
		signAlg := alg
		if s.downgradeResponseAlg != "" {
			signAlg = s.downgradeResponseAlg
		}
		origID := id
		if s.overrideRespOrigID != 0 {
			origID = s.overrideRespOrigID
		}
		algCanon, hashFn, err := resolveTSIGAlgorithm(signAlg)
		if err == nil {
			keyWire, _ := encodeDNSName(CanonicalFQDN(keyName))
			algWire, _ := encodeDNSName(algCanon)
			ts := uint64(time.Now().UTC().Unix())
			tsigVars := encodeTSIGVariables(keyWire, algWire, ts, defaultTSIGFudge, 0, nil)
			var reqMACLen [2]byte
			binary.BigEndian.PutUint16(reqMACLen[:], uint16(len(reqMAC)))
			mac := hmac.New(hashFn, s.tsigKeyBytes)
			mac.Write(reqMACLen[:])
			mac.Write(reqMAC)
			// Sign header with origID as required by RFC 8945.
			unsignedCopy := append([]byte(nil), resp...)
			binary.BigEndian.PutUint16(unsignedCopy[0:2], origID)
			mac.Write(unsignedCopy)
			mac.Write(tsigVars)
			respMAC := mac.Sum(nil)

			rdata := encodeTSIGRData(algWire, ts, defaultTSIGFudge, respMAC, origID, 0, nil)
			arCount := uint16(1)
			if s.extraTrailingRR {
				arCount = 2
			}
			binary.BigEndian.PutUint16(resp[10:12], arCount)
			resp = append(resp, keyWire...)
			resp = binary.BigEndian.AppendUint16(resp, TypeTSIG)
			resp = binary.BigEndian.AppendUint16(resp, ClassANY)
			resp = binary.BigEndian.AppendUint32(resp, 0)
			resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
			resp = append(resp, rdata...)
			if s.extraTrailingRR {
				// Append a trailing TXT RR after TSIG to violate RFC 8945 Section 5.1.
				extraName, _ := encodeDNSName("trailing.corp.example.")
				extraRData := encodeTXTRData("x")
				resp = append(resp, extraName...)
				resp = binary.BigEndian.AppendUint16(resp, TypeTXT)
				resp = binary.BigEndian.AppendUint16(resp, ClassIN)
				resp = binary.BigEndian.AppendUint32(resp, 60)
				resp = binary.BigEndian.AppendUint16(resp, uint16(len(extraRData)))
				resp = append(resp, extraRData...)
			}
		}
	}

	return resp
}

func TestMockDNS_Lookups_TCPFallback_SOA_CNAME_Propagation(t *testing.T) {
	srv := startMockDNSServer(t)
	ctx := context.Background()
	resolvers := []string{srv.addr}

	srv.mu.Lock()
	srv.txtRecords["_acme-challenge.app.example.com."] = []string{"token-one", "token-two"}
	srv.txtRecords["_acme-challenge.big.example.com."] = []string{"tcp-fallback-token"}
	srv.truncateUDPFor["_acme-challenge.big.example.com."] = true
	srv.soaZones["example.com."] = true
	srv.authoritySOA["_acme-challenge.deep.corp.internal."] = "corp.internal."
	srv.cnameRecords["_acme-challenge.delegated.example.com."] = "hop1.acme-zone.internal."
	srv.cnameRecords["hop1.acme-zone.internal."] = "final.acme-zone.internal."
	srv.cnameRecords["_acme-challenge.loop.example.com."] = "b.loop.example.com."
	srv.cnameRecords["b.loop.example.com."] = "_acme-challenge.loop.example.com."
	srv.delayedTXT["_acme-challenge.delayed.example.com."] = struct {
		after int
		val   string
	}{after: 3, val: "propagated-digest-value"}
	srv.mu.Unlock()

	// 1. LookupTXT over UDP (with compressed owner name)
	txts, err := LookupTXT(ctx, "_acme-challenge.app.example.com", resolvers)
	if err != nil {
		t.Fatalf("LookupTXT failed: %v", err)
	}
	if len(txts) != 2 || txts[0] != "token-one" || txts[1] != "token-two" {
		t.Fatalf("LookupTXT = %v, want [token-one token-two]", txts)
	}

	// 2. LookupTXT UDP TC=1 -> automatic TCP fallback
	bigTxts, err := LookupTXT(ctx, "_acme-challenge.big.example.com", resolvers)
	if err != nil || len(bigTxts) != 1 || bigTxts[0] != "tcp-fallback-token" {
		t.Fatalf("LookupTXT TCP fallback = (%v, %v), want [tcp-fallback-token]", bigTxts, err)
	}

	// 3. FindZoneBySOA via parent label walking (Answer SOA)
	zone, err := FindZoneBySOA(ctx, "_acme-challenge.sub.app.example.com", resolvers)
	if err != nil || zone != "example.com." {
		t.Fatalf("FindZoneBySOA (Answer) = (%q, %v), want example.com.", zone, err)
	}

	// 4. FindZoneBySOA via Authority section SOA
	zone2, err := FindZoneBySOA(ctx, "_acme-challenge.deep.corp.internal", resolvers)
	if err != nil || zone2 != "corp.internal." {
		t.Fatalf("FindZoneBySOA (Authority) = (%q, %v), want corp.internal.", zone2, err)
	}

	// 5. ResolveChallengeFQDN: normal, wildcard, explicit alias, multi-hop CNAME, cycle detection
	fqdn, err := ResolveChallengeFQDN(ctx, "*.app.example.com", "", resolvers)
	if err != nil || fqdn != "_acme-challenge.app.example.com." {
		t.Fatalf("ResolveChallengeFQDN wildcard = (%q, %v)", fqdn, err)
	}

	aliased, err := ResolveChallengeFQDN(ctx, "app.example.com", "override.acme.corp.example", resolvers)
	if err != nil || aliased != "override.acme.corp.example." {
		t.Fatalf("ResolveChallengeFQDN explicit alias = (%q, %v)", aliased, err)
	}

	delegated, err := ResolveChallengeFQDN(ctx, "delegated.example.com", "", resolvers)
	if err != nil || delegated != "final.acme-zone.internal." {
		t.Fatalf("ResolveChallengeFQDN CNAME chain = (%q, %v), want final.acme-zone.internal.", delegated, err)
	}

	if _, err := ResolveChallengeFQDN(ctx, "loop.example.com", "", resolvers); err == nil {
		t.Fatal("expected error for CNAME delegation cycle")
	}

	// 6. WaitForPropagation succeeds once record appears on 3rd poll
	if err := WaitForPropagation(ctx, "_acme-challenge.delayed.example.com.", "propagated-digest-value", resolvers, 2*time.Second, 20*time.Millisecond); err != nil {
		t.Fatalf("WaitForPropagation failed: %v", err)
	}

	// 7. WaitForPropagation times out when value never appears
	if err := WaitForPropagation(ctx, "_acme-challenge.missing.example.com.", "never-present", resolvers, 80*time.Millisecond, 20*time.Millisecond); err == nil {
		t.Fatal("expected timeout error from WaitForPropagation")
	}
}

func TestRFC2136Update_TSIG_And_Unsigned_And_Errors(t *testing.T) {
	srv := startMockDNSServer(t)
	ctx := context.Background()

	rawKey := []byte("0123456789abcdef0123456789abcdef")
	b64Key := base64.StdEncoding.EncodeToString(rawKey)

	srv.mu.Lock()
	srv.requireTSIG = true
	srv.tsigKeyName = "acme-key.corp.example."
	srv.tsigKeyBytes = rawKey
	srv.soaZones["corp.example."] = true
	srv.mu.Unlock()

	fqdn := "_acme-challenge.web.corp.example."

	// Add two TXT records (simulating wildcard + apex simultaneous challenge) with HMAC-SHA256
	if err := RFC2136Update(ctx, RFC2136Request{
		Server:        srv.addr,
		Zone:          "corp.example.",
		FQDN:          fqdn,
		Value:         "digest-apex-111",
		TTL:           60,
		TSIGKeyName:   "acme-key.corp.example.",
		TSIGSecret:    b64Key,
		TSIGAlgorithm: "hmac-sha256",
	}); err != nil {
		t.Fatalf("RFC2136Update add #1 (SHA256) failed: %v", err)
	}

	// Add second TXT record using HMAC-SHA512 over UDP
	if err := RFC2136Update(ctx, RFC2136Request{
		Server:        srv.addr,
		Zone:          "corp.example.",
		FQDN:          fqdn,
		Value:         "digest-wild-222",
		TTL:           60,
		TSIGKeyName:   "acme-key.corp.example.",
		TSIGSecret:    b64Key,
		TSIGAlgorithm: "hmac-sha512",
		UseUDP:        true,
	}); err != nil {
		t.Fatalf("RFC2136Update add #2 (SHA512 UDP) failed: %v", err)
	}

	txts, err := LookupTXT(ctx, fqdn, []string{srv.addr})
	if err != nil || len(txts) != 2 {
		t.Fatalf("expected 2 TXT records after adds, got (%v, %v)", txts, err)
	}

	// Delete only the first TXT record; second must survive.
	if err := RFC2136Update(ctx, RFC2136Request{
		Server:        srv.addr,
		Zone:          "corp.example.",
		FQDN:          fqdn,
		Value:         "digest-apex-111",
		Delete:        true,
		TSIGKeyName:   "acme-key.corp.example.",
		TSIGSecret:    b64Key,
		TSIGAlgorithm: "hmac-sha256",
	}); err != nil {
		t.Fatalf("RFC2136Update delete failed: %v", err)
	}

	txts, err = LookupTXT(ctx, fqdn, []string{srv.addr})
	if err != nil || len(txts) != 1 || txts[0] != "digest-wild-222" {
		t.Fatalf("expected only digest-wild-222 remaining, got (%v, %v)", txts, err)
	}

	// Wrong TSIG secret must return NOTAUTH + BADSIG
	badB64 := base64.StdEncoding.EncodeToString([]byte("wrong-key-bytes-1234567890123456"))
	err = RFC2136Update(ctx, RFC2136Request{
		Server:        srv.addr,
		Zone:          "corp.example.",
		FQDN:          fqdn,
		Value:         "should-fail",
		TSIGKeyName:   "acme-key.corp.example.",
		TSIGSecret:    badB64,
		TSIGAlgorithm: "hmac-sha256",
	})
	if err == nil || !strings.Contains(err.Error(), "BADSIG") || !strings.Contains(err.Error(), "NOTAUTH") {
		t.Fatalf("expected NOTAUTH + BADSIG error, got: %v", err)
	}

	// Wrong TSIG key name must return BADKEY
	err = RFC2136Update(ctx, RFC2136Request{
		Server:        srv.addr,
		Zone:          "corp.example.",
		FQDN:          fqdn,
		Value:         "should-fail",
		TSIGKeyName:   "unknown-key.corp.example.",
		TSIGSecret:    b64Key,
		TSIGAlgorithm: "hmac-sha256",
	})
	if err == nil || !strings.Contains(err.Error(), "BADKEY") {
		t.Fatalf("expected BADKEY error, got: %v", err)
	}

	// Server REFUSED RCODE reported cleanly
	srv.mu.Lock()
	srv.forcedRcode = RcodeRefused
	srv.mu.Unlock()
	err = RFC2136Update(ctx, RFC2136Request{
		Server:      srv.addr,
		Zone:        "corp.example.",
		FQDN:        fqdn,
		Value:       "refused-test",
		TSIGKeyName: "acme-key.corp.example.",
		TSIGSecret:  b64Key,
	})
	if err == nil || !strings.Contains(err.Error(), "REFUSED") {
		t.Fatalf("expected REFUSED error, got: %v", err)
	}

	// Unsigned update when server allows IP-ACL unsigned updates
	srv.mu.Lock()
	srv.forcedRcode = 0
	srv.requireTSIG = false
	srv.mu.Unlock()
	if err := RFC2136Update(ctx, RFC2136Request{
		Server: srv.addr,
		Zone:   "corp.example.",
		FQDN:   "_acme-challenge.unsigned.corp.example.",
		Value:  "unsigned-ok",
	}); err != nil {
		t.Fatalf("unsigned RFC2136Update failed: %v", err)
	}
}

func TestRFC2136Update_TSIGResponseSecurityChecks(t *testing.T) {
	srv := startMockDNSServer(t)
	ctx := context.Background()

	rawKey := []byte("0123456789abcdef0123456789abcdef")
	b64Key := base64.StdEncoding.EncodeToString(rawKey)

	srv.mu.Lock()
	srv.requireTSIG = true
	srv.tsigKeyName = "acme-key.corp.example."
	srv.tsigKeyBytes = rawKey
	srv.mu.Unlock()

	baseReq := RFC2136Request{
		Server:        srv.addr,
		Zone:          "corp.example.",
		FQDN:          "_acme-challenge.sec.corp.example.",
		Value:         "tsig-sec-val",
		TTL:           60,
		TSIGKeyName:   "acme-key.corp.example.",
		TSIGSecret:    b64Key,
		TSIGAlgorithm: "hmac-sha256",
	}

	// 1. Signed NOERROR response without TSIG RR must fail.
	srv.mu.Lock()
	srv.omitResponseTSIG = true
	srv.mu.Unlock()
	if err := RFC2136Update(ctx, baseReq); err == nil || !strings.Contains(err.Error(), "missing required TSIG") {
		t.Fatalf("expected missing TSIG signature error, got: %v", err)
	}
	srv.mu.Lock()
	srv.omitResponseTSIG = false
	srv.mu.Unlock()

	// 2. Algorithm downgrade (hmac-sha256 request -> hmac-md5 signed response) must fail.
	srv.mu.Lock()
	srv.downgradeResponseAlg = "hmac-md5"
	srv.mu.Unlock()
	if err := RFC2136Update(ctx, baseReq); err == nil || !strings.Contains(err.Error(), "does not match request algorithm") {
		t.Fatalf("expected TSIG algorithm mismatch error, got: %v", err)
	}
	srv.mu.Lock()
	srv.downgradeResponseAlg = ""
	srv.mu.Unlock()

	// 3. Mismatched OrigID in response TSIG must fail.
	srv.mu.Lock()
	srv.overrideRespOrigID = 0xBEEF
	srv.mu.Unlock()
	if err := RFC2136Update(ctx, baseReq); err == nil || !strings.Contains(err.Error(), "OrigID") {
		t.Fatalf("expected TSIG OrigID mismatch error, got: %v", err)
	}
	srv.mu.Lock()
	srv.overrideRespOrigID = 0
	srv.mu.Unlock()

	// 4. TSIG not positioned as final Additional RR must fail.
	srv.mu.Lock()
	srv.extraTrailingRR = true
	srv.mu.Unlock()
	if err := RFC2136Update(ctx, baseReq); err == nil || !strings.Contains(err.Error(), "final Additional RR") {
		t.Fatalf("expected misplaced TSIG error, got: %v", err)
	}
	srv.mu.Lock()
	srv.extraTrailingRR = false
	srv.mu.Unlock()
}

type fakeDeadlineConn struct {
	net.Conn
	deadline time.Time
}

func (f *fakeDeadlineConn) SetDeadline(t time.Time) error {
	f.deadline = t
	return nil
}

func TestDNSWire_Hardening_Bounds_CNAME_SOA_Failover_And_Resolvers(t *testing.T) {
	// 1. decodeDNSName rejects compression pointers into 12-byte header (ptr < 12).
	hdrPtrMsg := make([]byte, 14)
	hdrPtrMsg[12] = 0xC0
	hdrPtrMsg[13] = 4 // points into DNS header
	if _, _, err := decodeDNSName(hdrPtrMsg, 12); err == nil {
		t.Fatal("expected error for compression pointer into 12-byte header")
	}

	// 2. decodeDNSName enforces totalLen < 255 (max 255 wire bytes including root null).
	okName := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61) + "."
	okWire, err := encodeDNSName(okName)
	if err != nil || len(okWire) != 255 {
		t.Fatalf("expected 255-byte valid DNS name, got len=%d err=%v", len(okWire), err)
	}
	if _, _, err := decodeDNSName(okWire, 0); err != nil {
		t.Fatalf("expected 255-byte wire DNS name to decode cleanly, got: %v", err)
	}
	tooLongWire := append([]byte(nil), okWire[:len(okWire)-1]...)
	tooLongWire[len(tooLongWire)-62] = 62 // bump final label from 61 to 62 -> 256 wire bytes
	tooLongWire = append(tooLongWire, 'd', 0)
	if _, _, err := decodeDNSName(tooLongWire, 0); err == nil {
		t.Fatal("expected 256-byte wire DNS name to be rejected")
	}

	// 3. parseRRs bounds slice pre-allocation on malicious ANCOUNT=65535 in 12-byte packet.
	tinyPacket := make([]byte, 12)
	binary.BigEndian.PutUint16(tinyPacket[6:8], 65535) // ANCOUNT=65535
	if _, err := parseDNSMessage(tinyPacket); err == nil {
		t.Fatal("expected truncation error for 12-byte packet with ANCOUNT=65535")
	}

	// 4. setConnDeadline clamps to min(ctxDeadline, now+fallback).
	fc := &fakeDeadlineConn{}
	longCtx, cancelLong := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancelLong()
	before := time.Now()
	setConnDeadline(longCtx, fc, 5*time.Second)
	if fc.deadline.After(before.Add(6 * time.Second)) {
		t.Fatalf("setConnDeadline failed to clamp long ctx deadline: got %v after start", fc.deadline.Sub(before))
	}

	shortCtx, cancelShort := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelShort()
	before = time.Now()
	setConnDeadline(shortCtx, fc, 5*time.Second)
	if fc.deadline.After(before.Add(500 * time.Millisecond)) {
		t.Fatalf("setConnDeadline failed to honor shorter ctx deadline: got %v after start", fc.deadline.Sub(before))
	}

	// 5. Real UDP failover under a long outer context deadline.
	blackhole, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen blackhole udp: %v", err)
	}
	defer blackhole.Close()

	srv := startMockDNSServer(t)
	srv.mu.Lock()
	srv.txtRecords["_acme-challenge.failover.example.com."] = []string{"recovered-val"}
	srv.cnameRecords["_acme-challenge.nxtarget.example.com."] = "nonexistent.acme.internal."
	srv.cnameNXDomain["_acme-challenge.nxtarget.example.com."] = true
	srv.cnameRecords["_acme-challenge.rootcname.example.com."] = "."
	srv.mu.Unlock()

	origTimeout := dnsQueryTimeout
	dnsQueryTimeout = 100 * time.Millisecond
	defer func() { dnsQueryTimeout = origTimeout }()

	start := time.Now()
	vals, err := LookupTXT(longCtx, "_acme-challenge.failover.example.com.", []string{blackhole.LocalAddr().String(), srv.addr})
	if err != nil || len(vals) != 1 || vals[0] != "recovered-val" {
		t.Fatalf("UDP failover under long ctx failed: (%v, %v)", vals, err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("UDP failover took too long (%v); setConnDeadline clamping may be broken", elapsed)
	}

	// 6. LookupCNAME follows CNAME even when RCODE is NXDOMAIN (target does not exist yet).
	target, err := LookupCNAME(context.Background(), "_acme-challenge.nxtarget.example.com.", []string{srv.addr})
	if err != nil || target != "nonexistent.acme.internal." {
		t.Fatalf("LookupCNAME with NXDOMAIN RCODE = (%q, %v), want nonexistent.acme.internal.", target, err)
	}
	resolved, err := ResolveChallengeFQDN(context.Background(), "nxtarget.example.com", "", []string{srv.addr})
	if err != nil || resolved != "nonexistent.acme.internal." {
		t.Fatalf("ResolveChallengeFQDN with NXDOMAIN CNAME = (%q, %v), want nonexistent.acme.internal.", resolved, err)
	}

	// 7. ResolveChallengeFQDN rejects root "." CNAME target and explicit "." alias.
	if _, err := ResolveChallengeFQDN(context.Background(), "rootcname.example.com", "", []string{srv.addr}); err == nil {
		t.Fatal("expected error when CNAME resolves to root '.'")
	}
	if _, err := ResolveChallengeFQDN(context.Background(), "app.example.com", ".", []string{srv.addr}); err == nil {
		t.Fatal("expected error when explicit cname_alias is '.'")
	}

	// 8. Resolver parsers for /etc/resolv.conf and Windows registry lists.
	unixServers := parseResolvConf([]byte("# comment\nnameserver 10.0.0.53\nnameserver 10.0.0.53\nnameserver fd00::53\n"))
	if len(unixServers) != 2 || unixServers[0] != "10.0.0.53:53" || unixServers[1] != "[fd00::53]:53" {
		t.Fatalf("parseResolvConf = %v", unixServers)
	}
	winServers := parseWindowsDNSServerList("10.10.0.1, 10.10.0.2 0.0.0.0 fec0:0:0:ffff::1 fd00::10 10.10.0.1")
	if len(winServers) != 3 || winServers[0] != "10.10.0.1:53" || winServers[1] != "10.10.0.2:53" || winServers[2] != "[fd00::10]:53" {
		t.Fatalf("parseWindowsDNSServerList = %v", winServers)
	}
}

func TestLookupCNAME_RDataBounds_And_FindZoneBySOA_AncestorCheck(t *testing.T) {
	// Custom UDP mock server serving (a) malformed CNAME with 0-len RDATA,
	// (b) CNAME whose encoded name overflows RDATA bounds, and (c) unrelated Answer SOA.
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpConn.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req, err := parseDNSMessage(buf[:n])
			if err != nil || len(req.Questions) == 0 {
				continue
			}
			q := req.Questions[0]
			qwire, _ := encodeDNSName(q.Name)

			resp := make([]byte, 12)
			binary.BigEndian.PutUint16(resp[0:2], req.ID)
			binary.BigEndian.PutUint16(resp[2:4], 0x8180)
			binary.BigEndian.PutUint16(resp[4:6], 1)
			binary.BigEndian.PutUint16(resp[6:8], 1)
			resp = append(resp, qwire...)
			resp = binary.BigEndian.AppendUint16(resp, q.Type)
			resp = binary.BigEndian.AppendUint16(resp, q.Class)

			switch q.Name {
			case "_acme-challenge.empty-rdata.example.com.":
				// CNAME RR with rdlen=0
				resp = append(resp, 0xC0, 0x0C)
				resp = binary.BigEndian.AppendUint16(resp, TypeCNAME)
				resp = binary.BigEndian.AppendUint16(resp, ClassIN)
				resp = binary.BigEndian.AppendUint32(resp, 60)
				resp = binary.BigEndian.AppendUint16(resp, 0)
			case "_acme-challenge.overflow-rdata.example.com.":
				// CNAME RR claiming rdlen=2 containing truncated label [5, 'a'], followed by trailing bytes in another RR.
				binary.BigEndian.PutUint16(resp[6:8], 2)
				resp = append(resp, 0xC0, 0x0C)
				resp = binary.BigEndian.AppendUint16(resp, TypeCNAME)
				resp = binary.BigEndian.AppendUint16(resp, ClassIN)
				resp = binary.BigEndian.AppendUint32(resp, 60)
				resp = binary.BigEndian.AppendUint16(resp, 2)
				resp = append(resp, 5, 'a') // overflows RDATA into next RR bytes
				// Second RR provides enough bytes and a null byte so decodeDNSName would succeed if unbounded.
				resp = append(resp, 'b', 'c', 'd', 'e', 0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 0)
			default:
				// Return an unrelated SOA zone ("unrelated.other.") in Answer section.
				unrelWire, _ := encodeDNSName("unrelated.other.")
				soaRData := buildDummySOARData("unrelated.other.")
				resp = append(resp, unrelWire...)
				resp = binary.BigEndian.AppendUint16(resp, TypeSOA)
				resp = binary.BigEndian.AppendUint16(resp, ClassIN)
				resp = binary.BigEndian.AppendUint32(resp, 300)
				resp = binary.BigEndian.AppendUint16(resp, uint16(len(soaRData)))
				resp = append(resp, soaRData...)
			}
			_, _ = udpConn.WriteToUDP(resp, raddr)
		}
	}()

	addr := udpConn.LocalAddr().String()
	ctx := context.Background()

	if _, err := LookupCNAME(ctx, "_acme-challenge.empty-rdata.example.com.", []string{addr}); err == nil {
		t.Fatal("expected error for empty CNAME RDATA")
	}
	if _, err := LookupCNAME(ctx, "_acme-challenge.overflow-rdata.example.com.", []string{addr}); err == nil {
		t.Fatal("expected error for CNAME overflowing RDATA bounds")
	}
	if _, err := FindZoneBySOA(ctx, "_acme-challenge.app.example.com.", []string{addr}); err == nil {
		t.Fatal("expected FindZoneBySOA to reject unrelated Answer SOA")
	}
}
