package education

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Topic represents a built-in documentation topic.
type Topic struct {
	Name    string `json:"name"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
	Content string `json:"content"`
}

// MarshalTopicsJSON serializes all built-in documentation topics into canonical
// unescaped UTF-8 JSON matching docs.json at the repository root.
func MarshalTopicsJSON() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(GetTopics()); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// GetTopics returns all available documentation topics.
func GetTopics() []Topic {
	return []Topic{
		topicTLS(),
		topicTLSHandshake(),
		topicCerts(),
		topicChain(),
		topicCiphers(),
		topicCRL(),
		topicOCSP(),
		topicAIA(),
		topicVerdicts(),
		topicStartTLS(),
		topicRDP(),
		topicTroubleshooting(),
		topicGen(),
		topicACME(),
	}
}

// GetTopic returns a single topic by name, or nil if not found.
func GetTopic(name string) *Topic {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, t := range GetTopics() {
		if t.Name == name {
			return &t
		}
	}
	return nil
}

// TableOfContents returns a formatted table of contents.
func TableOfContents() string {
	var sb strings.Builder
	sb.WriteString("peep docs — Built-in TLS Reference Guide\n\n")
	sb.WriteString("Available topics:\n\n")
	for _, t := range GetTopics() {
		sb.WriteString(fmt.Sprintf("  %-20s %s\n", t.Name, t.Summary))
	}
	sb.WriteString("\nUsage: peep docs <topic>\n")
	sb.WriteString("Example: peep docs tls\n")
	return sb.String()
}

func topicTLS() Topic {
	return Topic{
		Name:    "tls",
		Title:   "TLS — Transport Layer Security",
		Summary: "What is TLS? Version history and why versions matter.",
		Content: `
TLS — Transport Layer Security
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

TLS is the protocol that puts the "S" in "HTTPS." It encrypts the data
between your browser (or any client) and a server so nobody in between
can read or tamper with it.

QUICK HISTORY:
  • SSL 2.0 (1995) — Broken (DROWN / RFC 6176). Never use.
  • SSL 3.0 (1996) — Also broken (POODLE / RFC 7568). Never use.
  • TLS 1.0 (1999) — Deprecated 2021. Has known vulnerabilities.
  • TLS 1.1 (2006) — Deprecated 2021. Slightly better, still bad.
  • TLS 1.2 (2008) — Still good! Most of the Internet runs on this.
  • TLS 1.3 (2018) — The best. Faster handshakes, stronger security.

WHAT YOU NEED TO KNOW:
  1. If you see SSLv2, SSLv3, TLS 1.0, or TLS 1.1 → That's a problem. Upgrade ASAP.
  2. TLS 1.2 is fine as long as the cipher suite is strong.
  3. TLS 1.3 is the current recommended target.
  4. 'peep scan <host>' probes SSLv2, SSLv3, and TLS 1.0–1.3 in pure Go (and
     'peep <host>' inspects cleartext cert chains from legacy SSLv2/SSLv3-only
     appliances without executing deprecated SSLv2/SSLv3 encryption).

TLS 1.2 vs TLS 1.3 — KEY DIFFERENCES:
  • TLS 1.2: 2 round-trips to complete handshake (slower)
    TLS 1.3: 1 round-trip (faster), supports 0-RTT resumption
  • TLS 1.2: Cipher suite negotiation includes key exchange + auth + cipher
    TLS 1.3: Only 5 cipher suites, all secure by design — no bad choices
  • TLS 1.2: Supports RSA key exchange (no Forward Secrecy)
    TLS 1.3: REQUIRES ephemeral key exchange (always Forward Secrecy)
  • TLS 1.2: Server cert sent in plaintext during handshake
    TLS 1.3: Server cert is encrypted during handshake (more privacy)
  See: peep docs tls-handshake for the full handshake flow diagrams.

HTTP/1.1 vs HTTP/2 — HOW TLS IS AFFECTED:
  • HTTP/1.1: One request per TCP connection (or pipelining, rarely used)
    HTTP/2:   Multiplexed — many requests over a single TLS connection
  • HTTP/2 practically requires TLS (all major browsers enforce it)
  • HTTP/2 uses ALPN (Application-Layer Protocol Negotiation) during the
    TLS handshake to agree on "h2" (HTTP/2) vs "http/1.1"
  • HTTP/2 has a cipher suite blacklist — some ciphers valid in TLS 1.2
    are rejected by HTTP/2 (e.g., AES-CBC based suites)
  • HTTP/3 uses QUIC (UDP-based), which has TLS 1.3 built in

FUN FACT:
  "SSL" and "TLS" are often used interchangeably, but SSL is technically
  dead. When someone says "SSL certificate," they mean a certificate used
  with TLS. It's like calling every tissue a "Kleenex."
`,
	}
}

func topicTLSHandshake() Topic {
	return Topic{
		Name:    "tls-handshake",
		Title:   "TLS Handshake — How Connections Are Established",
		Summary: "TLS 1.2 vs 1.3 handshake flows, ALPN, and 0-RTT.",
		Content: `
TLS Handshake — How Connections Are Established
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

The TLS handshake is the process where a client and server agree on
how to encrypt their conversation. It happens before any application
data (like HTTP requests) can be sent.

──────────────────────────────────────────────────────
TLS 1.2 HANDSHAKE (2 Round-Trips)
──────────────────────────────────────────────────────

  Client                              Server
    │                                    │
    │──── ClientHello ──────────────────>│  Round-trip 1
    │     (supported ciphers,            │
    │      supported TLS versions,       │
    │      random bytes,                 │
    │      ALPN: [h2, http/1.1])         │
    │                                    │
    │<─── ServerHello ──────────────────│
    │     (chosen cipher,                │
    │      chosen TLS version,           │
    │      random bytes,                 │
    │      ALPN: h2)                     │
    │<─── Certificate ──────────────────│  [WARN] Sent in PLAINTEXT!
    │     (server cert chain)            │
    │<─── ServerKeyExchange ────────────│  (if using ECDHE)
    │<─── ServerHelloDone ──────────────│
    │                                    │
    │──── ClientKeyExchange ────────────>│  Round-trip 2
    │──── ChangeCipherSpec ─────────────>│
    │──── Finished ─────────────────────>│
    │                                    │
    │<─── ChangeCipherSpec ─────────────│
    │<─── Finished ─────────────────────│
    │                                    │
    │═══════ ENCRYPTED DATA ═══════════│  [ENCRYPTED] Now encrypted!

  Total: 2 round-trips before first byte of data
  [WARN] The server certificate is visible to anyone watching the network
  [WARN] If RSA key exchange is used (no ECDHE), no Forward Secrecy

──────────────────────────────────────────────────────
TLS 1.3 HANDSHAKE (1 Round-Trip)
──────────────────────────────────────────────────────

  Client                              Server
    │                                    │
    │──── ClientHello ──────────────────>│  Single round-trip!
    │     (supported ciphers,            │
    │      key_share: [ECDHE params],    │
    │      supported_versions: [1.3],    │
    │      ALPN: [h2, http/1.1])         │
    │                                    │
    │<─── ServerHello ──────────────────│
    │     (chosen cipher,                │
    │      key_share: [ECDHE params])    │
    │<─── {EncryptedExtensions} ────────│  [ENCRYPTED] Everything below is encrypted!
    │<─── {Certificate} ────────────────│  [ENCRYPTED] Cert is ENCRYPTED (not visible)
    │<─── {CertificateVerify} ──────────│  [ENCRYPTED]
    │<─── {Finished} ──────────────────│  [ENCRYPTED]
    │                                    │
    │──── {Finished} ──────────────────>│  [ENCRYPTED]
    │                                    │
    │═══════ ENCRYPTED DATA ═══════════│  [ENCRYPTED] Ready!

  Total: 1 round-trip before first byte of data
  [PASS] Server certificate is ENCRYPTED (privacy improvement)
  [PASS] Forward Secrecy is ALWAYS on (ECDHE is mandatory)
  [PASS] Fewer messages, fewer options, fewer things to go wrong

──────────────────────────────────────────────────────
TLS 1.3 — 0-RTT RESUMPTION (Zero Round-Trips)
──────────────────────────────────────────────────────

  If the client has connected to this server before, TLS 1.3 can send
  application data IMMEDIATELY — zero round-trips:

  Client                              Server
    │                                    │
    │──── ClientHello ──────────────────>│  0 round-trips!
    │     + early_data (0-RTT)           │
    │     (encrypted with previous       │
    │      session key)                  │
    │                                    │
    │<─── ServerHello + data ───────────│
    │                                    │
    │═══════ ENCRYPTED DATA ═══════════│

  [WARN] 0-RTT data is NOT replay-protected! An attacker could capture and
      resend it. Only safe for idempotent requests (GET, not POST).
  Tip: Most servers disable 0-RTT by default for this reason.

──────────────────────────────────────────────────────
ALPN — Application-Layer Protocol Negotiation
──────────────────────────────────────────────────────

  ALPN happens INSIDE the TLS handshake. It's how the client and server
  agree on which application protocol to use BEFORE sending any data.

  Common ALPN values:
    • "h2"        → HTTP/2
    • "http/1.1"  → HTTP/1.1
    • "h3"        → HTTP/3 (over QUIC)

  Why it matters:
    • HTTP/2 REQUIRES ALPN. If the server doesn't advertise "h2",
      the client falls back to HTTP/1.1.
    • This is why HTTP/2 effectively requires TLS — ALPN only exists
      inside the TLS handshake.
    • If you see HTTP/1.1 when you expected HTTP/2, check if the server's
      TLS config advertises ALPN "h2".
    * On Direct TLS probes, peep passively offers ALPN ["h2", "http/1.1"]
      (automatically falling back without ALPN if a non-HTTP appliance
      rejects ALPN) and displays the negotiated protocol in the summary
      header, handshake card, and JSON ("alpn").

------------------------------------------------------
MUTUAL TLS (mTLS) -- CLIENT CERTIFICATE REQUESTS
------------------------------------------------------

  In standard TLS, only the server presents a certificate. In mutual TLS
  (mTLS), the server sends a CertificateRequest message during the
  handshake asking the client to authenticate with an X.509 certificate too:

    * Optional mTLS (MTLS_CLIENT_CERT_REQUESTED):
      The server asks for a client cert but still completes the handshake
      if none is sent (e.g. nginx 'ssl_verify_client optional').

    * Mandatory mTLS (MTLS_CLIENT_CERT_REQUIRED):
      The server requires a valid client cert and aborts the handshake if
      none is sent. peep passively captures and audits the server's
      certificate chain and decodes the server's AcceptableCAs list
      before the handshake terminates.

──────────────────────────────────────────────────────
SIDE-BY-SIDE SUMMARY
──────────────────────────────────────────────────────

  Feature              TLS 1.2           TLS 1.3
  ─────────────────    ────────────────  ────────────────
  Round-trips          2                 1 (or 0 with 0-RTT)
  Forward Secrecy      Optional          Always (mandatory)
  Cert visibility      Plaintext         Encrypted
  Cipher suites        300+ choices      5 choices (all good)
  0-RTT resumption     No                Yes (with caveats)
  RSA key exchange     Allowed           Removed
  CBC ciphers          Allowed           Removed
  ChangeCipherSpec     Required          Removed
  Session tickets      Optional          Built-in (PSK)
`,
	}
}

func topicCerts() Topic {
	return Topic{
		Name:    "certs",
		Title:   "Certificates — Leaf, Intermediate, and Root",
		Summary: "Types of certificates and what each one does.",
		Content: `
Certificates — The Chain of Trust
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Think of certificates like a chain of vouching:

LEAF CERTIFICATE (aka "End-Entity" or "Server Certificate")
  • This is the cert installed on the server.
  • It proves "I am example.com."
  • It CANNOT sign other certificates.
  • It's the one your browser checks first.
  • This is the cert that expires and needs renewal.

INTERMEDIATE CERTIFICATE (aka "Issuing CA")
  • This cert signed the leaf cert — it's the notary.
  • The server MUST send this along with the leaf cert.
  • If it's missing, many clients will show an error.
  • Tip: When someone says "Add the Issuing cert", "The Issuing cert is missing",
       or "Make sure you send the Issuing cert with the Leaf" they mean this one.
  • There can be multiple intermediates in a chain.

ROOT CERTIFICATE (aka "Root CA" or "Trust Anchor")
  • The ultimate authority — the top of the trust chain.
  • This cert lives in your OS/browser's trust store.
  • The server should NOT send this — the client already has it.
  • Root CAs are distributed by organizations like DigiCert, Let's Encrypt, Sectigo, etc.
  • Tip: Your organization may also have its own Root CA (internal/private PKI).
       If so, that Root CA cert must be installed on all corporate devices
       (laptops, servers, phones) for internal services to be trusted.

SUBJECT ALTERNATIVE NAMES (SANs) vs COMMON NAME (CN)
  • Every TLS server leaf certificate MUST include a Subject Alternative Name
    (SAN) extension listing all DNS hostnames (DNS:example.com) and/or IP
    addresses (IP:192.0.2.10) it covers.
  • Matching against the legacy Subject Common Name (CN) was deprecated by
    RFC 2818 in May 2000 and banned by the CA/Browser Forum.
  • Modern browsers (Chrome 58+, Edge, Firefox, Safari) and TLS stacks (Go,
    Rustls, OpenSSL, Python, curl) strictly ignore CN and reject SAN-less
    certificates — even for internal/private CAs.
  • [WARN] Cross-OS gotcha: legacy Windows CryptoAPI may silently fall back to CN
    when no SAN extension is present, making a broken cert look fine on some
    Windows tools while failing everywhere else. peep enforces strict SAN
    verification deterministically across every OS and flag.

COMMON MISTAKES:
  1. Forgetting to install the intermediate cert → broken chain!
  2. Putting the hostname only in Common Name (CN) with no SAN extension →
     rejected by every modern browser and TLS client!
  3. Installing the root cert on the server → unnecessary, wastes bandwidth.
  4. Confusing which cert goes where → the leaf goes on the server,
     the intermediate goes WITH the leaf, the root stays in the trust store.
`,
	}
}

func topicChain() Topic {
	return Topic{
		Name:    "chain",
		Title:   "Chain of Trust — How Certificate Chains Work",
		Summary: "How chain of trust works, and common chain problems.",
		Content: `
Chain of Trust
━━━━━━━━━━━━━━━━━━━

The chain of trust is how a browser or other application decides to trust a certificate:

  Root CA (DigiCert)             ← Already in your trust store
   │
   └── Intermediate CA           ← Server must send this!
       │
       └── Leaf Cert             ← Installed on the server
           (*.example.com)

The browser or other application checks:
  1. Does the leaf cert cover the hostname I'm connecting to?
  2. Was the leaf cert signed by the intermediate?
  3. Was the intermediate signed by a root I trust?

If any link in this chain is broken → [FAIL] CONNECTION REFUSED.

COMMON CHAIN PROBLEMS:

  [FAIL] Missing Intermediate:
     The server only sends the leaf cert. Some browsers or applications can
     "fill in the gap" by fetching intermediates, but many clients can't.
     Fix: Install the intermediate cert alongside the leaf cert.

  [FAIL] Wrong Order:
     Certs should be sent: leaf → intermediate → (optional root).
     If they're shuffled, some TLS libraries get confused.
     Fix: Concatenate cert files in the correct order.

  [FAIL] Wrong Intermediate:
     The server sends an intermediate that didn't actually sign the leaf.
     This usually happens after a CA reissues their intermediate.
     Fix: Download the correct intermediate from your CA's website.

  [WARN] Unnecessary Root:
     The server sends the root CA cert. Not harmful, but pointless —
     the client already has it. Just wastes bandwidth.

──────────────────────────────────────────────────────
CHAIN COMPOSITION — WHAT THE SERVER SHOULD SEND
──────────────────────────────────────────────────────

  What the server sends       Verdict       Why
  ─────────────────────────   ───────────   ─────────────────────────────────
  Leaf only                   [FAIL] BROKEN     No chain — clients can't verify
  Leaf + Intermediate(s)      [PASS] OPTIMAL    Recommended — this is the right chain
  Leaf + Root (no inter.)     [FAIL] BROKEN     Missing the link between leaf & root
  Leaf + Inter. + Root        [WARN] SUBOPTIMAL Works but wastes bytes; root can't
                                             establish trust from the wire

  Key insight: If a client doesn't have the Root CA in its trust
  store, sending it won't help — a client will never trust a Root CA
  just because a random server handed it over. Trust stores are curated
  by OS vendors (Apple, Microsoft, Mozilla) after extensive vetting,
  not crowd-sourced from random TLS connections.

  See also: peep docs aia
`,
	}
}

func topicCiphers() Topic {
	return Topic{
		Name:    "ciphers",
		Title:   "Cipher Suites — What They Are and Why They Matter",
		Summary: "Cipher suites explained simply.",
		Content: `
Cipher Suites
━━━━━━━━━━━━━━━━━━

A cipher suite is a recipe for encryption. When your browser or other
application connects to a server, they negotiate which recipe to use.

A cipher suite name looks like this:
  TLS_AES_256_GCM_SHA384

That breaks down into:
  • Key Exchange: How the two sides share a secret key (e.g., ECDHE)
  • Authentication: How the server proves its identity (e.g., RSA, ECDSA)
  • Encryption: How the actual data is encrypted (e.g., AES-256-GCM)
  • MAC/Hash: How data integrity is verified (e.g., SHA384)

[PASS] GOOD CIPHER SUITES (use these):
  • Anything with AES-GCM or ChaCha20-Poly1305
  • Anything with ECDHE (provides Forward Secrecy)
  • TLS 1.3 suites (they're all good by design)

[WARN] OKAY BUT AGING:
  • AES-CBC modes (vulnerable to padding oracle attacks in some configs)
  • RSA key exchange without ECDHE (no Forward Secrecy)

[FAIL] BAD CIPHER SUITES (avoid these):
  • RC4 — Broken. Banned by RFC 7465.
  • DES / 3DES — Too slow and too weak.
  • NULL encryption — Literally no encryption at all.
  • EXPORT ciphers — Intentionally weakened. A Cold War relic.

FORWARD SECRECY:
  If a cipher suite has "ECDHE" or "DHE," it has Forward Secrecy.
  This means that even if someone steals the server's private key LATER,
  they can't decrypt past conversations. It's like a self-destructing message.

TLS 1.2 vs TLS 1.3 — CIPHER DIFFERENCES:
  TLS 1.2:
    • 300+ possible cipher suites (many of them bad)
    • The client sends a list; the server picks one
    • You CAN negotiate weak/insecure suites if configured poorly
    • Cipher suite name includes key exchange + auth + cipher + MAC
      Example: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256

  TLS 1.3:
    • Only 5 cipher suites exist (all secure)
    • Key exchange is separate — always ECDHE or DHE (Forward Secrecy)
    • No more RSA key exchange, no more CBC, no more RC4
    • Cipher suite name is simpler — just cipher + hash
      Example: TLS_AES_128_GCM_SHA256

HTTP/2 CIPHER REQUIREMENTS:
  HTTP/2 has a blacklist of cipher suites that are NOT allowed, even if
  TLS 1.2 would normally accept them. Key restrictions:
  • AES-CBC suites are blacklisted (only AES-GCM or ChaCha20 allowed)
  • RSA key exchange (without ECDHE) is blacklisted
  • Minimum TLS 1.2 is required (in practice, most use TLS 1.3)
  • If your server offers only CBC ciphers, HTTP/2 connections will fail
    even though plain HTTPS (HTTP/1.1) might work fine
  Tip: If HTTP/2 works but HTTP/1.1 falls back to a weaker cipher, that's
     a sign your server's cipher config needs attention.

──────────────────────────────────────────────────────
WHY SPECIFIC CIPHERS ARE DANGEROUS
──────────────────────────────────────────────────────

  Cipher/Mode     Attack           Year   Impact
  ──────────────  ───────────────  ─────  ──────────────────────────────────
  RC4             Bar-mitzvah/     2013+  Statistical biases leak plaintext;
                  Royal cipher            banned by RFC 7465 (2015)
  AES-CBC         BEAST            2011   Chosen-plaintext IV attack on
                                          TLS 1.0 CBC; client-side exploit
  AES-CBC         Lucky13          2013   Timing side-channel in CBC
                                          padding verification
  SSLv2 (all)     DROWN            2016   Cross-protocol RSA oracle; banned
                                          by RFC 6176 (2011)
  SSLv3 + CBC     POODLE           2014   Padding oracle; killed SSL 3.0 (RFC 7568)
  3DES/Blowfish   Sweet32          2016   Birthday-bound collision after
                                          ~32 GB; practical in long sessions
  DES             Brute force      1999   56-bit key cracked in <24 hrs
  NULL            (none needed)    —      Literally no encryption at all
  EXPORT          FREAK/Logjam     2015   Intentionally weak keys (40–512
                                          bit); Cold War–era US export law

──────────────────────────────────────────────────────
FORWARD SECRECY — ECDHE vs RSA KEY EXCHANGE
──────────────────────────────────────────────────────

  Forward Secrecy (aka Perfect Forward Secrecy / PFS) means that
  compromising the server's long-term private key does NOT compromise
  past TLS sessions. Each session uses a fresh, ephemeral key pair.

  Key Exchange   Forward Secrecy?   How it works
  ───────────    ────────────────   ──────────────────────────────────
  RSA            [FAIL] No          Client encrypts a secret with the
                                    server's RSA public key. If that
                                    key leaks, all past traffic is
                                    decryptable. Game over.
  ECDHE          [PASS] Yes         Both sides generate a fresh
                                    elliptic-curve key pair PER
                                    session. The shared secret is
                                    never transmitted. If the server's
                                    long-term key leaks, past sessions
                                    are safe.
  DHE            [PASS] Yes         Same idea as ECDHE, but with
                                    classical Diffie-Hellman. Slower
                                    and requires larger parameters.

  [WARN] TLS 1.3 removed RSA key exchange entirely.
  Tip: If your cipher suite name contains "ECDHE" or "DHE," you have
     Forward Secrecy. If it starts with "TLS_RSA_WITH_", you don't.

──────────────────────────────────────────────────────
AEAD vs CBC — ENCRYPTION MODES
──────────────────────────────────────────────────────

  AEAD (Authenticated Encryption with Associated Data):
    • Encrypts AND authenticates in a single operation
    • Examples: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
    • Immune to padding oracle attacks (no padding!)
    • TLS 1.3 ONLY allows AEAD ciphers

  CBC (Cipher Block Chaining):
    • Encrypts in blocks, then uses a separate MAC for authentication
    • Vulnerable to timing attacks (Lucky13), padding oracles (POODLE)
    • The encrypt-then-MAC vs MAC-then-encrypt debate haunted TLS for years
    • Still allowed in TLS 1.2 but blacklisted by HTTP/2

  Rule of thumb: If the cipher name ends in "-GCM" or is "ChaCha20-
  Poly1305," it's AEAD. If it says "-CBC," it's the old mode.

──────────────────────────────────────────────────────
HTTP/2 CIPHER BLACKLIST — DETAILS
──────────────────────────────────────────────────────

  RFC 7540 (HTTP/2) maintains a blacklist of TLS 1.2 cipher suites
  that MUST NOT be used with HTTP/2. Key entries:

  • All AES-CBC suites (e.g., TLS_RSA_WITH_AES_128_CBC_SHA)
  • All RC4 suites
  • All NULL / anon / EXPORT suites
  • Static RSA key exchange (no forward secrecy)
  • 3DES suites

  If your server negotiates an HTTP/2 connection with a blacklisted
  cipher, the client MUST treat it as a connection error (INADEQUATE_
  SECURITY). In practice, browsers will fall back to HTTP/1.1.

  Tip: If peep shows HTTP/2 but a CBC cipher → something is misconfigured.
     If peep shows HTTP/1.1 when you expected HTTP/2 → check ciphers.
`,
	}
}

func topicVerdicts() Topic {
	return Topic{
		Name:    "verdicts",
		Title:   "Verdicts — Dual-Scale Grading System",
		Summary: "How peep scores Browser vs Service/API compatibility.",
		Content: `
Verdicts — Dual-Scale Grading System
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

peep evaluates TLS configurations on two scales:

  [Browser] Browser Compatibility
     How modern browsers (Chrome, Firefox, Safari, Edge) will handle this cert.
     Browsers are forgiving — they dynamically rebuild chains, soft-fail on
     OCSP/CRL, and auto-fix many misconfigurations.

  [Service] Service / API Compatibility
     How strict programmatic clients will handle this cert.
     Go's crypto/tls, OpenSSL, Java, curl, and other tools enforce strict chain
     order, require proper revocation checking, and reject aggressively.

THE THREE GRADES
━━━━━━━━━━━━━━━━

  Main Character Energy (PASS)
    Everything is configured correctly. No issues found.

  Mall Cop Credentials (WARN)
    It works, but there are concerns. Weak configurations, expiring certs,
    missing best practices. Not broken, but could be better.

  Written in Crayon (FAIL)
    Critical issues. Expired certs, broken chains, insecure ciphers, or
    revoked certificates. Clients will reject this connection.

HOW GRADING WORKS
━━━━━━━━━━━━━━━━━

Both verdicts start with a base grade:

  base = worst(HandshakeGrade, ChainGrade)

Then warnings are applied:

  Service/API:  worst(base, ALL warning severities)
  Browser:      worst(base, non-browser-safe warning severities)

The service verdict is always >= the browser verdict. The browser verdict
can never be worse than the service verdict.

BROWSER-SAFE WARNINGS
━━━━━━━━━━━━━━━━━━━━━

These findings are suppressed when computing the Browser verdict:

  Chain Issues:
    CHAIN_WRONG_ORDER         Browsers rebuild chain order dynamically
    CHAIN_UNNECESSARY_ROOT    Browsers ignore extra root certs in the chain

  OCSP/Revocation:
    OCSP_STAPLE_MISSING       Browsers soft-fail OCSP by default
    OCSP_STAPLE_STALE         Browsers soft-fail stale staples
    OCSP_UNKNOWN              Browsers soft-fail "unknown" OCSP responses
    OCSP_ERROR                Browsers soft-fail OCSP errors
    OCSP_NETWORK_ERROR        Scanner network issue (already info-level)

  CRL:
    CRL_STALE                 Browsers use CRLite/CRLSets, not live CRL fetches
    CRL_FETCH_FAILED          Browsers use pre-built revocation lists
    CRL_NETWORK_ERROR         Scanner network issue (already info-level)

  Certificate Transparency:
    CT_NO_SCTS                Chrome has its own CT infrastructure
    CT_PARSE_ERROR            Browsers don't block on SCT parse errors

  Validity:
    CERT_LONG_VALIDITY        Browsers warn but don't block on long validity

NOT BROWSER-SAFE (both verdicts fail):
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  CERT_EXPIRED               All clients reject expired certs
  CERT_MISSING_SANS          All modern browsers & clients reject SAN-less certs
  CERT_CN_ONLY               Deprecated Common Name fallback is rejected universally
  CERT_HOSTNAME_MISMATCH     All clients reject hostname mismatches
  CERT_SELF_SIGNED           Browsers show scary interstitial
  CHAIN_MISSING_INTERMEDIATE Browsers try AIA fetching but it's unreliable
  CIPHER_INSECURE            Insecure negotiated ciphers fail both scales
  CIPHER_ENUM_INSECURE       Insecure ciphers are rejected everywhere
  SSL_V2/SSL_V3/TLS_V10/11   Legacy negotiated SSL/TLS versions fail both scales
  PROBE_SSLV2/SSLV3/TLSV10/11 Legacy protocols are blocked by all modern clients
  *_REVOKED                  Revoked certs are rejected universally
  *_MUST_STAPLE              Must-Staple violations are enforced by browsers

WHEN VERDICTS DIVERGE
━━━━━━━━━━━━━━━━━━━━━

When the browser and service verdicts differ, peep shows root cause codes:

  VERDICTS
    [Browser]      Main Character Energy
    [Service]      Written in Crayon
       -> CHAIN_WRONG_ORDER

This tells you: your website works fine in browsers, but your API clients
(Go, Java, OpenSSL, curl) may have issues with the out-of-order chain.

SPECIAL VERDICT: UNNECESSARY MAIN CHARACTER ARC
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

When the ONLY finding is CHAIN_UNNECESSARY_ROOT (the server sent the root CA
cert in the chain, which is harmless but wasteful), peep displays a special
verdict: "Unnecessary Main Character Arc"

This means: everything is correct. The only issue is the server is sending
an extra cert (the root) that clients already have in their trust store.
It adds latency to the handshake without adding any security benefit.

PRIVATE CA AUTO-DETECTION
━━━━━━━━━━━━━━━━━━━━━━━━━

peep auto-detects private/internal CAs using a confidence scoring system.
When a private CA is detected, public-CA-only warnings are automatically
suppressed — no need to pass --internal-ca:

  Auto-suppressed for private CAs:
    CT_NO_SCTS              Private CAs don't participate in CT
    CT_PARSE_ERROR          SCTs are a public CA concept
    CERT_LONG_VALIDITY      CA/B Forum 398-day limit is for public CAs only

  [WARN] Note: Missing SANs (CERT_MISSING_SANS) and CN-only fallback (CERT_CN_ONLY)
     are NEVER suppressed for private/internal CAs — modern browsers and TLS
     libraries require SANs regardless of whether the CA is public or private.

  Detection evidence includes:
    - Trust store validation (known public CA brand vs unknown root)
    - LDAP URIs, internal domains, RFC1918 IPs in AIA/CDP
    - Internal keywords in issuer/subject DN
    - Certificate policy OIDs (CA/B Forum compliance)
    - Embedded SCT presence
    - Public CA branding + policy OID combinations

JSON OUTPUT
━━━━━━━━━━━

In JSON mode, both verdicts appear:

  {
    "overall_status": "fail",     // Service verdict (backwards compat)
    "verdicts": {
      "browser_verdict": "pass",
      "service_verdict": "fail",
      "root_causes": ["CHAIN_WRONG_ORDER"]
    }
  }

See also: peep docs chain, peep docs ocsp, peep docs ciphers
`,
	}
}

func topicStartTLS() Topic {
	return Topic{
		Name:    "starttls",
		Title:   "STARTTLS — Upgrading Plaintext to Encrypted",
		Summary: "What STARTTLS is and which protocols use it.",
		Content: `
STARTTLS — The Upgrade Path
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

STARTTLS is NOT a protocol — it's a command that tells a server:
"Hey, let's switch from plaintext to encrypted."

HOW IT WORKS:
  1. Client connects via plaintext TCP
  2. Client sends a protocol-specific command (e.g., EHLO for SMTP)
  3. Server advertises that it supports STARTTLS
  4. Client sends the STARTTLS command
  5. Both sides perform a TLS handshake
  6. Connection is now encrypted

PROTOCOLS THAT USE STARTTLS:
  • SMTP (ports 25, 587) — Email sending
  • LDAP (port 389) — Directory services
  • IMAP (port 143) — Email reading
  • POP3 (port 110) — Email reading (legacy)
  • FTP (port 21) — File transfer
  • XMPP — Chat/messaging

PROTOCOLS THAT USE IMPLICIT TLS (no STARTTLS needed):
  • HTTPS (port 443) — Web
  • SMTPS (port 465) — Email sending (direct TLS)
  • LDAPS (port 636) — Directory services (direct TLS)
  • IMAPS (port 993) — Email reading (direct TLS)

WHY THIS MATTERS FOR TROUBLESHOOTING:
  You can't just run "openssl s_client -connect server:587" to check
  an SMTP cert. You need the "-starttls smtp" flag, or use a tool
  like peep that handles it automatically.

Tip: peep auto-detects STARTTLS protocols by port number, or you can
   force it with: peep --proto smtp server:587

──────────────────────────────────────────────────────
SMTP STARTTLS — WIRE-LEVEL SEQUENCE
──────────────────────────────────────────────────────

  Here's exactly what happens on the wire when STARTTLS upgrades
  an SMTP connection to TLS:

  Client                              Server
    │                                    │
    │──── TCP SYN ──────────────────────>│  1. TCP handshake
    │<─── TCP SYN-ACK ──────────────────│
    │──── TCP ACK ──────────────────────>│
    │                                    │
    │<─── 220 mail.example.com ESMTP ───│  2. Plaintext SMTP greeting
    │                                    │
    │──── EHLO client.example.com ─────>│  3. Client identifies itself
    │                                    │
    │<─── 250-mail.example.com ─────────│  4. Server capabilities
    │     250-SIZE 35882577              │
    │     250-STARTTLS            ←──────│  [PASS] Server advertises STARTTLS
    │     250 HELP                       │
    │                                    │
    │──── STARTTLS ────────────────────>│  5. Client requests upgrade
    │                                    │
    │<─── 220 Ready to start TLS ───────│  6. Server agrees
    │                                    │
    │──── [TLS ClientHello] ───────────>│  7. Standard TLS handshake
    │<─── [TLS ServerHello + Cert] ─────│     begins (see: peep docs
    │     ... handshake continues ...    │     tls-handshake)
    │                                    │
    │═══════ ENCRYPTED SMTP ═══════════│  8. EHLO again over TLS

  [WARN] Steps 1-6 are ALL in plaintext. Anyone watching the network can
     see the EHLO, the server capabilities, and the STARTTLS command.

──────────────────────────────────────────────────────
STARTTLS STRIPPING ATTACK
──────────────────────────────────────────────────────

  Because the STARTTLS negotiation happens in plaintext, a man-in-the-
  middle (MITM) attacker can tamper with it:

  1. Attacker intercepts the server's capability response
  2. Attacker removes the "250-STARTTLS" line
  3. Client thinks server doesn't support TLS
  4. Client continues in plaintext → attacker reads everything

  This is called a "STARTTLS stripping" attack, and it's trivially
  easy on any network where the attacker controls the path (e.g.,
  public Wi-Fi, compromised router, nation-state censorship).

  Defenses:
    • MTA-STS (RFC 8461): policy that says "always require TLS for
      this domain" — prevents downgrade
    • DANE/TLSA (RFC 7672): DNS-based cert pinning via DNSSEC
    • Implicit TLS (see below): skip STARTTLS entirely

──────────────────────────────────────────────────────
IMPLICIT TLS — THE MODERN BEST PRACTICE
──────────────────────────────────────────────────────

  RFC 8314 (2018) recommends implicit TLS on port 465 for email
  submission instead of STARTTLS on port 587:

  Port   Protocol       TLS Model        Status
  ─────  ─────────────  ───────────────  ──────────────────────────
  25     SMTP relay     STARTTLS         Still used for MTA-to-MTA
  587    SMTP submit    STARTTLS         Legacy (but still common)
  465    SMTP submit    Implicit TLS     [PASS] Recommended (RFC 8314)

  With implicit TLS, the TLS handshake begins IMMEDIATELY after the
  TCP connection — no plaintext phase, no STARTTLS command, no
  stripping vulnerability. It's the same model as HTTPS on port 443.

──────────────────────────────────────────────────────
OTHER PROTOCOLS USING STARTTLS
──────────────────────────────────────────────────────

  LDAP STARTTLS:
    • Port 389 (plaintext LDAP) → STARTTLS upgrade
    • Uses LDAP Extended Operation OID 1.3.6.1.4.1.1466.20037
    • Client sends ExtendedRequest with this OID
    • Server responds with ExtendedResponse (resultCode: success)
    • TLS handshake begins
    • Alternative: use LDAPS on port 636 (implicit TLS)

  FTP AUTH TLS (RFC 4217):
    • Port 21 (FTP control channel) → AUTH TLS command
    • Server responds with 234 (AUTH command OK, TLS negotiation follows)
    • TLS handshake begins on the control channel
    • Data channel encryption requires PROT P (Protected) command
    • Alternative: SFTP (SSH-based, port 22) — completely different protocol
`,
	}
}

func topicRDP() Topic {
	return Topic{
		Name:    "rdp",
		Title:   "RDP — Why RDP Certificates Are Special",
		Summary: "Why RDP needs special handling for cert inspection.",
		Content: `
RDP — The Diva of Protocols
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

RDP (Remote Desktop Protocol) on port 3389 is... special.

Unlike HTTPS, you can't just connect and do a TLS handshake. RDP
requires a multi-step negotiation before it will even consider TLS:

  1. Client sends an X.224 Connection Request
     (This is a legacy ISO transport layer protocol)
  2. In that request, the client says "I want to use TLS"
  3. Server responds with X.224 Connection Confirm
     (Either agreeing to TLS or suggesting something else)
  4. ONLY THEN does the TLS handshake begin

This is why:
  [FAIL] openssl s_client -connect server:3389 — DOESN'T WORK
  [FAIL] curl https://server:3389             — DOESN'T WORK
  [PASS] peep server:3389                     — WORKS!

COMMON RDP CERT ISSUES:
  • Self-signed certs — Windows generates a self-signed cert by default.
    This is normal for internal RDP, but causes browser-like warnings.
  • Wrong hostname — The cert might be issued to the server's internal
    name, but you're connecting via external DNS.
  • Expired certs — The auto-generated cert eventually expires and
    Windows doesn't always auto-renew it.
  • NLA (Network Level Authentication) — If NLA is required, RDP uses
    PROTOCOL_HYBRID (CredSSP), which adds another layer of authentication
    on top of TLS.

Tip: peep automatically handles the X.224 negotiation when it sees
   port 3389. No special flags needed.

──────────────────────────────────────────────────────
RDP — WIRE-LEVEL HANDSHAKE SEQUENCE
──────────────────────────────────────────────────────

  RDP's pre-TLS negotiation uses binary protocols (TPKT/X.224/T.125),
  NOT text-based commands like STARTTLS. Here's the full sequence:

  Client                              Server
    │                                    │
    │──── TCP SYN ──────────────────────>│  1. TCP handshake
    │<─── TCP SYN-ACK ──────────────────│
    │──── TCP ACK ──────────────────────>│
    │                                    │
    │──── TPKT + X.224 CR (with ────────>│  2. X.224 Connection Request
    │     requestedProtocols =           │     Binary packet, NOT text
    │     PROTOCOL_SSL | PROTOCOL_HYBRID)│     Client says "I want TLS"
    │                                    │
    │<─── TPKT + X.224 CC (with ────────│  3. X.224 Connection Confirm
    │     selectedProtocol =             │     Server agrees to TLS
    │     PROTOCOL_SSL)                  │     (or PROTOCOL_HYBRID for NLA)
    │                                    │
    │──── [TLS ClientHello] ───────────>│  4. Standard TLS handshake
    │<─── [TLS ServerHello + Cert] ─────│     begins (see: peep docs
    │     ... handshake continues ...    │     tls-handshake)
    │                                    │
    │═══════ ENCRYPTED RDP ════════════│  5. RDP session over TLS

  [WARN] This is NOT STARTTLS — RDP uses its own binary X.224/T.125
     protocol for negotiation. You can't telnet to port 3389 and type
     commands. This is why generic TLS tools can't inspect RDP certs.

──────────────────────────────────────────────────────
NLA — NETWORK LEVEL AUTHENTICATION
──────────────────────────────────────────────────────

  When NLA is enabled (the default in modern Windows), the flow uses
  PROTOCOL_HYBRID instead of PROTOCOL_SSL:

    PROTOCOL_HYBRID = TLS + CredSSP (Credential Security Support Provider)

  With NLA:
    1. TLS handshake completes first (encrypts the channel)
    2. CredSSP runs OVER TLS to authenticate the user (NTLM or Kerberos)
    3. User credentials are verified BEFORE the RDP session starts
    4. If auth fails, the connection drops — no desktop is shown

  Without NLA (legacy mode):
    1. TLS handshake completes
    2. Full RDP session starts (desktop rendered)
    3. Windows login screen appears over the RDP session
    4. User enters credentials

  NLA is more secure because it prevents unauthenticated users from
  consuming server resources (no desktop rendering until authenticated).

  [WARN] NLA requires TLS — if TLS negotiation fails, NLA can't work.
     This means RDP cert issues ALSO break NLA authentication.

──────────────────────────────────────────────────────
WHY RDP CERTS ARE OFTEN SELF-SIGNED
──────────────────────────────────────────────────────

  By default, Windows generates a self-signed certificate for RDP.
  Here's why this is so common:

  1. Auto-generated: when Remote Desktop is enabled, Windows creates
     a self-signed cert automatically. No admin action needed.
  2. Internal use: RDP is typically used on internal networks where
     public CA certs aren't required or practical.
  3. Hostname mismatch: internal servers often have names like
     "SRV-APP-01.corp.local" — public CAs won't issue certs for
     non-public domains (.local, .internal, .corp).
  4. Cost / effort: historically, getting a cert for every internal
     server was expensive and operationally painful.
  5. No browser UI: RDP clients show a warning dialog that users
     dismiss ("Do you trust this computer?") — there's no padlock
     icon or address bar to signal trust level.

  Best practice for enterprise RDP:
    • Deploy certs from your internal CA via Group Policy
    • Use the "Remote Desktop Session Host Certificate" template
    • Configure via: gpedit → Computer Config → Admin Templates →
      Windows Components → Remote Desktop Services → Security →
      "Server authentication certificate template"
    • This eliminates the self-signed cert warning for domain-joined
      machines that trust your internal CA
`,
	}
}

func topicTroubleshooting() Topic {
	return Topic{
		Name:    "troubleshooting",
		Title:   "Troubleshooting — Common Issues and What to Check",
		Summary: "Common TLS problems and what to check first.",
		Content: `
Troubleshooting Guide
━━━━━━━━━━━━━━━━━━━━━━━━━

When something's wrong with TLS, here's your checklist:

1. CERT EXPIRED?
   Run: peep <host>
   Look for: [FAIL] in the expiry line
   Fix: Renew the certificate from your CA

2. WRONG CERT / HOSTNAME MISMATCH / MISSING SANs?
   Run: peep <host>
   Look for: "[FAIL] Hostname does NOT match" or "Covers: NONE (missing SAN extension!)"
   Fix: Issue a cert with a Subject Alternative Name (SAN) extension covering
   every required DNS name or IP (e.g., openssl req ... -addext "subjectAltName = DNS:example.com").
   The legacy Common Name (CN) alone is ignored by all modern browsers and TLS clients!

3. MISSING INTERMEDIATE?
   Run: peep <host>
   Look for: "[FAIL] Missing intermediate certificate"
   Fix: Download the intermediate cert from your CA and install it
   alongside the leaf cert

4. WRONG CHAIN ORDER?
   Run: peep <host>
   Look for: "[FAIL] Chain order is wrong"
   Fix: Re-concatenate your cert files: leaf cert first, then intermediate(s)

5. OLD SSL/TLS VERSION?
   Run: peep <host> (or peep scan <host> to probe SSLv2, SSLv3, and TLS 1.0–1.3)
   Look for: [FAIL] on SSL/TLS version
   Fix: Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1 in your server config

6. WEAK CIPHER SUITE?
   Run: peep <host>
   Look for: [FAIL] on cipher suite
   Fix: Update your server's cipher suite configuration to prefer
   AES-GCM and ECDHE-based suites

7. CONNECTION REFUSED / TIMEOUT?
   Possible causes:
   • Firewall blocking the port
   • Service not running
   • Wrong port number
   • DNS resolution issues
   Fix: Check if the port is open with: nc -zv <host> <port>

8. SELF-SIGNED CERT?
   Run: peep <host>
   Look for: "Self-signed!"
   Note: This might be intentional for internal services.
   If it's public-facing, get a real cert (Let's Encrypt is free!).

9. CIPHER SUITE MISMATCH?
   Symptom: "handshake failure" or "no shared cipher" errors
   What it means: The client and server couldn't agree on an encryption
   algorithm. They each have a list of cipher suites they support, and
   if those lists have ZERO overlap, the connection fails.
   Common causes:
   • Server only allows modern ciphers (TLS 1.3) but client is old
   • Client requires strong ciphers but server still offers only legacy ones
   • Hardened server config disabled suites the client needs
   • FIPS-mode clients that only allow a specific subset of ciphers
   Run: peep scan <host> to see which cipher suites the server supports
   Fix: Compare the server's supported suites with what the client needs.
   One side needs to add support for a suite the other already has.
   Tip: If the server is yours, update the cipher suite config.
      If the client is yours, update or patch the client.
      If neither is yours... good luck.

PRO TIP: Use -d for detailed cert cards, -r for raw X.509 fields, or -v for PEM + raw X.509:
   peep -d <host>
   peep -v <host>

──────────────────────────────────────────────────────
JAVA / WEBSPHERE
──────────────────────────────────────────────────────

  Common errors and fixes:

  [FAIL] "PKIX path building failed"
    Cause: The CA chain (intermediate + root) is not in Java's truststore.
    Fix: Import the CA chain into the JVM's cacerts file:
      keytool -importcert -alias myca -file intermediate.crt \
        -keystore $JAVA_HOME/lib/security/cacerts -storepass changeit

  [FAIL] Keystore vs Truststore confusion
    • Keystore (-Djavax.net.ssl.keyStore): holds YOUR cert + private key
      (used when the server or client needs to present its own identity)
    • Truststore (-Djavax.net.ssl.trustStore): holds CA certs you TRUST
      (used to verify the other side's certificate)
    • Default truststore: $JAVA_HOME/lib/security/cacerts

  Debug TLS in Java:
    -Djavax.net.debug=ssl,handshake
    (produces verbose handshake logs — look for "found trusted certificate")

  CRL checking in Java:
    -Dcom.sun.security.enableCRLDP=true
    -Dcom.sun.net.ssl.checkRevocation=true

  [WARN] Gotcha: you MUST restart the JVM after truststore changes.
     Hot-reloading truststores is not supported by default.

  WebSphere-specific:
    • SSL repertoire configuration in admin console
    • Node agent truststores vs DMGR truststores — both need the CA
    • "CWPKI0022E" → missing CA cert in the repertoire's truststore

──────────────────────────────────────────────────────
APACHE httpd / mod_ssl
──────────────────────────────────────────────────────

  [FAIL] SSLCertificateChainFile deprecated
    As of Apache 2.4.8, SSLCertificateChainFile is deprecated.
    Fix: Concatenate leaf + intermediates into a single PEM file and
    use SSLCertificateFile for the bundle:
      cat leaf.crt intermediate.crt > bundle.crt
    [WARN] Cert order matters: leaf FIRST, then intermediate(s).

  Recommended TLS configuration:
    SSLProtocol             all -SSLv3 -TLSv1 -TLSv1.1
    SSLCipherSuite          ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
    SSLHonorCipherOrder     on
    SSLCompression          off

  Tip: Test with: peep <host>:443 after changes.

──────────────────────────────────────────────────────
NGINX
──────────────────────────────────────────────────────

  [FAIL] "SSL: error:... certificate verify failed" from clients
    Cause: ssl_certificate does not include the full chain.
    Fix: Concatenate leaf + intermediates into one file:
      cat leaf.crt intermediate.crt > fullchain.crt
    Then: ssl_certificate /path/to/fullchain.crt;

  Recommended TLS configuration:
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;

  [WARN] Common mistake: separate cert and chain files without concatenation.
     nginx's ssl_certificate must be a single file with the full chain.
     ssl_certificate_key is ONLY for the private key.

──────────────────────────────────────────────────────
F5 BIG-IP LTM
──────────────────────────────────────────────────────

  [FAIL] Cert/key not assigned or profile not applied
    • Client SSL profile: presents the server's cert to incoming clients
    • Server SSL profile: validates backend server certs (BIG-IP as client)
    • Both must be assigned to the Virtual Server (VS)
    • A cert/key pair can exist in the system but still not be applied

  Cipher group configuration:
    • Use cipher groups (not cipher strings) in 14.x+
    • Assign cipher group to the SSL profile, not individual ciphers
    • tmsh: list ltm cipher group <name> to verify

  Debug:
    tcpdump -nni 0.0:nnnp -s0 -w /var/tmp/capture.pcap host <client-ip>
    ssldump -ADNd -i /var/tmp/capture.pcap

──────────────────────────────────────────────────────
NODE.js
──────────────────────────────────────────────────────

  [FAIL] "DEPTH_ZERO_SELF_SIGNED_CERT"
    Cause: connecting to a server with a self-signed cert.
    Fix: pass the CA cert via tls.createSecureContext() or the
    https.Agent ca option:
      const agent = new https.Agent({ ca: fs.readFileSync('ca.crt') });

  [FAIL] "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
    Cause: the server is missing intermediate certificates.
    Fix: fix the SERVER's chain (install intermediates), not the client.

  [FAIL] NODE_TLS_REJECT_UNAUTHORIZED=0 is NOT a fix.
     It disables ALL certificate verification — hostname, expiry, chain,
     revocation. It's the "rm -rf" of TLS debugging. Never use in prod.

  Tip: Don't override Node.js cipher defaults — they're already good.
     If you must customize, use tls.DEFAULT_CIPHERS as a starting point.

──────────────────────────────────────────────────────
KUBERNETES / OPENSHIFT
──────────────────────────────────────────────────────

  [FAIL] Ingress TLS secret must contain the full chain
    The tls.crt field in a TLS secret must include leaf + intermediates:
      cat leaf.crt intermediate.crt > fullchain.crt
      kubectl create secret tls my-tls --cert=fullchain.crt --key=tls.key
    [WARN] kubectl create secret tls does NOT concatenate for you.

  OpenShift Routes:
    spec.tls.certificate must include intermediates.
    spec.tls.caCertificate is for the CA cert (for re-encrypt routes).

  Cert-manager:
    • certificate.spec.isCA: true is for CA certs only — do NOT set this
      on leaf/server certificates
    • Check Certificate and CertificateRequest resources for errors:
      kubectl describe certificate <name>

  [WARN] Gotcha: renewed cert in secret but pods not restarted.
     Many ingress controllers and sidecars (Envoy, nginx) don't auto-
     reload when the secret changes. Restart pods or use reloader:
       kubectl rollout restart deployment/<name>

──────────────────────────────────────────────────────
HAPROXY
──────────────────────────────────────────────────────

  PEM bundle for bind: key + leaf + intermediates in one file:
    cat server.key leaf.crt intermediate.crt > haproxy-bundle.pem
    bind *:443 ssl crt /path/to/haproxy-bundle.pem

  Recommended TLS settings:
    ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256
    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets

  [WARN] Don't include the root CA in the PEM bundle — it's unnecessary
     and can confuse some clients.

──────────────────────────────────────────────────────
GENERAL GOTCHAS
──────────────────────────────────────────────────────

  • Certificate order: always leaf first, then intermediate(s).
    Wrong order causes "unable to verify" errors in strict clients.

  • Expired intermediates: the intermediate cert can expire before
    the leaf cert. This breaks the chain even though the leaf is valid.
    Fix: check ALL certs in the chain with: peep -d <host>

  • Clock skew: if the server or client clock is wrong, certs appear
    "not yet valid" or "expired." Check with: date; ntpstat

  • SNI misconfiguration: multi-domain servers must serve the right
    cert based on the requested hostname (SNI). If SNI is missing or
    the server ignores it, clients get the wrong (default) cert.
    Test with:
      peep 192.0.2.10:443 --sni api.example.com
      peep api.example.com --connect-to 192.0.2.10

  * Pre-flight bundle & private-key mismatch before reload:
    Audit local PEM/DER files and verify private-key match offline before
    restarting nginx, Apache, HAProxy, or Envoy:
      peep ./fullchain.pem --key ./privkey.pem --sni api.example.com

  * Fleet certificate drift across load-balanced backends:
    Verify every node behind a load balancer serves the same serial:
      peep web1.example.com web2.example.com web3.example.com
      peep --targets hosts.txt

  * CI & monitoring renewal gates (exit code 2):
    Use --fail and --min-days <N> in cron/CI pipelines (0 = pass,
    1 = operational/connection error, 2 = fail verdict or < N days left):
      peep --fail --min-days 30 api.example.com

  • HSTS + cert renewal failure = locked out users.
    If HSTS (Strict-Transport-Security) is enabled and your cert
    expires or is replaced with an untrusted cert, browsers will
    REFUSE to connect — no "proceed anyway" option. You're locked out
    until the cert is fixed or the HSTS max-age expires.
    Tip: Start with short HSTS max-age values during initial deployment.
`,
	}
}

func topicCRL() Topic {
	return Topic{
		Name:    "crl",
		Title:   "CRL — Certificate Revocation Lists",
		Summary: "How CRLs work, freshness, HTTPS pitfalls, and CRL vs OCSP.",
		Content: `
CRL — Certificate Revocation Lists
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

A CRL is a signed list of revoked certificate serial numbers published
by a Certificate Authority (CA). When a cert is compromised, stolen,
or decommissioned early, the CA adds its serial to the CRL so relying
parties know to reject it.

──────────────────────────────────────────────────────
CRL DISTRIBUTION POINTS (CDPs)
──────────────────────────────────────────────────────

  CDPs are URLs embedded in the certificate's X.509 extensions that
  tell clients where to download the CRL. A certificate can have
  multiple CDPs for redundancy. Example (from a cert extension):

    CRL Distribution Points:
      URI: http://crl.example.com/intermediate.crl

  Tip: CDPs are usually HTTP (not HTTPS) — see below for why.
  Tip: Microsoft AD CS often embeds ldap:///CN=... CDPs in internal certs.
     When peep encounters an LDAP CDP during "peep scan", it tries any
     HTTP fallback CDP automatically and prints ready-to-run verification
     commands for both Unix (ldapsearch) and Windows (certutil -URL).

──────────────────────────────────────────────────────
CRL LIFECYCLE
──────────────────────────────────────────────────────

  Every CRL contains two critical timestamps:

  Field           Meaning
  ─────────────   ──────────────────────────────────────────
  ThisUpdate      When this CRL was published / became valid
  NextUpdate      When clients should fetch a newer CRL

  Typical refresh intervals:
    • Public CAs: every 1–7 days
    • Enterprise / internal CAs: every 1–24 hours
    • High-security environments: every 1–6 hours

──────────────────────────────────────────────────────
FRESHNESS & STALENESS
──────────────────────────────────────────────────────

  When NextUpdate passes and a client can't fetch a newer CRL:
    • Some clients reject the cert outright (hard-fail)
    • Some clients proceed anyway (soft-fail) — this is the default
      in most browsers
    • Some clients use cached CRLs for a grace period

  A stale CRL is dangerous: if a cert was revoked AFTER the last CRL
  was published, clients with the stale CRL won't know. They'll accept
  a compromised certificate as valid.

──────────────────────────────────────────────────────
HTTPS CRL ENDPOINTS — THE CHICKEN-AND-EGG PROBLEM
──────────────────────────────────────────────────────

  Why are most CDP URLs plain HTTP instead of HTTPS?

  To validate an HTTPS CRL endpoint, the client needs to verify the
  endpoint's own TLS certificate. That cert might itself need a CRL
  check — creating a circular dependency. The client can't validate
  the CRL server's cert without a CRL, and can't get the CRL without
  validating the server.

  This is why almost all CDPs use HTTP:
    [PASS] http://crl.digicert.com/sha2-ev.crl     ← Standard
    [FAIL] https://crl.digicert.com/sha2-ev.crl    ← Chicken-and-egg!

  CRLs are cryptographically signed by the CA anyway, so transport-
  layer encryption isn't needed for integrity — only for privacy
  (which CRLs don't typically require).

──────────────────────────────────────────────────────
CERTS WITHOUT CDPs
──────────────────────────────────────────────────────

  Some certificates don't include CRL Distribution Points at all.
  Reasons:
    • The CA uses OCSP exclusively (see: peep docs ocsp)
    • Short-lived certs (e.g., Let's Encrypt — 90-day certs with
      OCSP but no CRL for end-entity certs)
    • Internal/private PKI with its own revocation mechanism
    • Root CA certs (roots are never revoked via CRL — they're
      removed from the trust store directly by OS vendors)

──────────────────────────────────────────────────────
REVOCATION REASON CODES
──────────────────────────────────────────────────────

  When a CA revokes a certificate, it assigns a reason code:

  Code  Reason                 When it's used
  ────  ─────────────────────  ───────────────────────────────────────
  0     Unspecified            Default when no specific reason given
  1     Key Compromise         Private key leaked or stolen
  2     CA Compromise          The issuing CA's key was compromised
  3     Affiliation Changed    Org changed (e.g., company acquisition)
  4     Superseded             Replaced by a newer certificate
  5     Cessation of Operation Service shut down, domain abandoned
  6     Certificate Hold       Temporarily suspended (can be unrevoked)
  8     Remove from CRL        Used to "un-hold" a cert (code 6)
  9     Privilege Withdrawn    Authorization to hold cert was revoked
  10    AA Compromise          Attribute Authority was compromised

  [WARN] Code 7 is unused (there is no reason code 7).
  Tip: Code 1 (Key Compromise) is the scariest — it means someone else
     may have the private key and can impersonate the server.

──────────────────────────────────────────────────────
CRL vs OCSP — COMPARISON
──────────────────────────────────────────────────────

  Feature              CRL                     OCSP
  ─────────────────    ──────────────────────  ──────────────────────
  Model                Download full list       Query per-certificate
  Latency              High (download whole     Low (single request)
                       file, can be MBs)
  Freshness            Periodic (hours/days)    Near real-time
  Bandwidth            Heavy (grows with        Light (single cert)
                       revocations)
  Privacy              Better (local check,     Worse without stapling
                       CA doesn't see queries)  (CA sees every site)
  Offline support      Yes (cached CRL works)   No (needs network)
  Server support       Not needed               Can be stapled (preferred)
  Browser support      Declining (Chrome         Mixed (Firefox uses
                       removed CRL checking)    CRLite instead)

  Tip: Modern best practice: OCSP Stapling + CRL as fallback.
     See also: peep docs ocsp

──────────────────────────────────────────────────────
HARD-FAIL vs SOFT-FAIL REVOCATION CHECKING
──────────────────────────────────────────────────────

  When a client can't reach the CRL endpoint (or OCSP responder), it
  has two options:

  Mode         Behavior                     Default in
  ───────────  ─────────────────────────    ──────────────────────────
  Soft-fail    Assume cert is valid,        Browsers (Chrome, Safari,
               proceed with connection      Edge), most HTTP clients
  Hard-fail    Require definitive "not      Java apps, mTLS systems,
               revoked" or abort            enterprise middleware

  Why do browsers use soft-fail?
    • Performance: CRL/OCSP checks add latency to every connection
    • Privacy: live OCSP queries leak browsing history to the CA
    • Availability: if a CA's CRL/OCSP endpoint goes down under
      hard-fail, every site using that CA becomes unreachable

  Browser-specific approaches:
    • Chrome: uses CRLSets (pre-distributed compressed revocation
      data, similar to CRLite) + OCSP stapling. Does NOT query OCSP
      responders directly. No soft-fail because there's no query.
    • Firefox: uses CRLite (pre-distributed bloom filter of ALL
      revoked certs). Hard-fail locally, no network dependency.
    • Safari/Edge: soft-fail OCSP with short timeouts.

  [WARN] Soft-fail is vulnerable: an attacker who compromises a cert's
     private key can ALSO block the client's CRL/OCSP requests (e.g.,
     by MITMing the network). The client soft-fails and accepts the
     revoked cert. This is the fundamental weakness of soft-fail.

  Chromium enterprise policy:
    RequireOnlineRevocationChecksForLocalAnchors forces hard-fail
    for certificates chained to private/enterprise CAs. This is
    useful for corporate environments where you control the CA and
    can guarantee OCSP/CRL availability.

──────────────────────────────────────────────────────
WHO ENFORCES HARD-FAIL?
──────────────────────────────────────────────────────

  Many non-browser clients default to hard-fail, or can be configured
  for it. If you run any of these, CRL availability is critical:

  Platform / Client                How to enable / notes
  ───────────────────────────────  ──────────────────────────────────
  Java (JSSE)                      -Dcom.sun.security.enableCRLDP=true
                                   -Dcom.sun.net.ssl.checkRevocation=true
                                   -Djava.security.debug=certpath
  WebSphere / Liberty              SSL repertoire → CRL/OCSP config
  WildFly / JBoss (Elytron)        trust-manager → certificate-
                                   revocation-lists attribute
  mTLS / mutual TLS systems        Both sides check revocation;
                                   client cert CRL failures abort
  F5 BIG-IP (Server SSL)           Server SSL profile → CRL checking
                                   with "authenticate" set to "require"
  Palo Alto (SSL decryption)       CRL/OCSP checking for forward
                                   proxy and inbound inspection
  Cisco ASA / Firepower            CRL checking on RAVPN and S2S
                                   VPN certificate validation
  Government / FedRAMP             NIST 800-52 recommends hard-fail
                                   for revocation checking
  PCI-DSS / HIPAA environments     Often mandated by compliance policy
  Internal PKI deployments         Custom TLS clients often default
                                   to hard-fail for internal CAs
  Custom TLS clients (Go, Rust)    Depends on implementation; many
                                   security-focused clients hard-fail

──────────────────────────────────────────────────────
BEST PRACTICES
──────────────────────────────────────────────────────

  If you control the CA (private/enterprise PKI):
    • Use hard-fail — you can guarantee CRL/OCSP availability
    • Deploy highly-available OCSP responders (load-balanced, geo-
      distributed) and CRL endpoints (CDN-backed)
    • Monitor CRL/OCSP infrastructure — if it goes down under
      hard-fail, ALL connections to certs issued by that CA will fail
    • Set aggressive CRL refresh intervals (1–6 hours)

  For public CAs (DigiCert, Let's Encrypt, Sectigo, etc.):
    • Rely on OCSP stapling — configure your server to staple
    • Consider OCSP Must-Staple (RFC 7633) on your certs for
      guaranteed revocation enforcement without client-side queries
    • Use short-lived certificates (90 days or less) to reduce the
      window of exposure if revocation fails
    • Don't depend on CRL/OCSP endpoint availability — you don't
      control the CA's infrastructure

  Universal advice:
    • Monitor your CRL Distribution Point and OCSP responder URLs
      with uptime monitoring (Pingdom, UptimeRobot, etc.)
    • If running hard-fail: test failover — simulate CRL/OCSP
      endpoint outages and verify your clients handle it correctly
    • Keep CRL sizes manageable — large CRLs (10+ MB) cause timeout
      issues. Use partitioned CRLs or OCSP for high-volume CAs
`,
	}
}

func topicOCSP() Topic {
	return Topic{
		Name:    "ocsp",
		Title:   "OCSP — Online Certificate Status Protocol",
		Summary: "Stapled vs live OCSP, status meanings, Must-Staple, and privacy.",
		Content: `
OCSP — Online Certificate Status Protocol
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

OCSP is a real-time protocol for checking whether a specific
certificate has been revoked. Instead of downloading an entire CRL,
the client (or server) sends a single query for one certificate's
serial number and gets back a signed response: Good, Revoked, or
Unknown.

──────────────────────────────────────────────────────
TWO MODES: STAPLED vs LIVE
──────────────────────────────────────────────────────

  1. OCSP Stapling (server-side, preferred):
     • The SERVER periodically fetches the OCSP response from the CA
     • During the TLS handshake, the server "staples" the response
       to the Certificate message
     • The client gets proof of freshness without contacting the CA
     • No privacy leak — the CA never sees who's visiting the site
     • [PASS] Fast, private, and reliable

  2. Live OCSP Query (client-side):
     • The CLIENT connects to the CA's OCSP responder during the
       TLS handshake
     • Adds latency (extra network round-trip)
     • The CA sees every site the client visits (privacy issue)
     • If the OCSP responder is down, the client must decide:
       proceed (soft-fail) or abort (hard-fail)
     • [FAIL] Adds latency, leaks privacy, depends on responder uptime

──────────────────────────────────────────────────────
OCSP RESPONDER URLs
──────────────────────────────────────────────────────

  The OCSP responder URL is found in the certificate's Authority
  Information Access (AIA) extension:

    Authority Information Access:
      OCSP - URI: http://ocsp.digicert.com

  Like CRL CDPs, OCSP responder URLs are typically HTTP (not HTTPS)
  to avoid the chicken-and-egg TLS validation problem.

──────────────────────────────────────────────────────
STATUS MEANINGS
──────────────────────────────────────────────────────

  Status     Meaning
  ─────────  ────────────────────────────────────────────────
  Good       Certificate is NOT revoked (as of ThisUpdate)
  Revoked    Certificate IS revoked — stop trusting it!
  Unknown    OCSP responder doesn't know about this cert
             (could mean wrong responder, CA doesn't track
             it, or serial number not in CA's database)

  [WARN] "Good" only means "not revoked" — it does NOT validate expiry,
     hostname, key strength, or anything else about the cert.

──────────────────────────────────────────────────────
FRESHNESS: ProducedAt, ThisUpdate, NextUpdate
──────────────────────────────────────────────────────

  Field           Meaning
  ─────────────   ──────────────────────────────────────────
  ProducedAt      When the OCSP responder generated this response
  ThisUpdate      The most recent time the status was confirmed
  NextUpdate      When the client should fetch a fresh response

  If NextUpdate has passed and a new response can't be fetched, the
  stapled response is considered stale. Clients may reject it (strict
  mode) or proceed anyway (lenient mode).

──────────────────────────────────────────────────────
OCSP MUST-STAPLE
──────────────────────────────────────────────────────

  The "OCSP Must-Staple" extension (RFC 7633, OID 1.3.6.1.5.5.7.1.24)
  is set in the certificate itself. When present:

    • The server MUST include a stapled OCSP response
    • If the staple is missing, the client MUST reject the connection
    • This eliminates soft-fail — if the OCSP status can't be verified,
      the connection dies

  Tip: Must-Staple is opt-in per certificate. It's the strongest
     revocation enforcement available in TLS today.

  [WARN] If your server doesn't support OCSP stapling and you enable
     Must-Staple on the cert, ALL connections will fail. Test first.

──────────────────────────────────────────────────────
SOFT-FAIL vs HARD-FAIL
──────────────────────────────────────────────────────

  What happens when the client can't reach the OCSP responder?

  Mode         Behavior                    Who does this
  ───────────  ────────────────────────    ─────────────────────────
  Soft-fail    Proceed anyway              Most browsers (Chrome,
               (assume "Good")             Safari, Edge)
  Hard-fail    Reject the connection       Firefox (with CRLite),
               (assume "Revoked")          some enterprise configs

  The problem with soft-fail: an attacker who compromises a cert's
  private key can ALSO block OCSP queries (by MITMing the OCSP
  responder URL). The client soft-fails, and the revoked cert works.

  The problem with hard-fail: if the OCSP responder has an outage,
  EVERY site using that CA becomes unreachable. CAs have outages.

──────────────────────────────────────────────────────
CRLite (FIREFOX)
──────────────────────────────────────────────────────

  Firefox takes a different approach entirely: CRLite.

  Instead of querying OCSP or downloading CRLs, Mozilla pre-computes
  a compressed bloom-filter of ALL revoked certificates and pushes it
  to every Firefox installation via Remote Settings.

  Benefits:
    • No real-time queries (no privacy leak, no latency)
    • Hard-fail without fragility (data is pre-distributed)
    • Covers ALL certificates, not just the one being checked
    • Updated multiple times per day

  This is why Firefox can hard-fail on revocation without causing
  outages. Other browsers haven't adopted this approach yet.

──────────────────────────────────────────────────────
PRIVACY — THE HIDDEN COST OF LIVE OCSP
──────────────────────────────────────────────────────

  Without OCSP stapling, every time a client connects to a site, it
  also tells the CA which site it's visiting. The CA's OCSP responder
  receives:
    • The certificate serial number (identifies the site)
    • The client's IP address
    • The timestamp

  This creates a browsing history at the CA level. CAs promise not to
  use this data, but the capability exists.

  OCSP Stapling eliminates this entirely — the server fetches the
  response, the client never contacts the CA.

  Tip: This is one of the strongest arguments for OCSP Stapling.
     See also: peep docs aia
`,
	}
}

func topicAIA() Topic {
	return Topic{
		Name:    "aia",
		Title:   "AIA — Authority Information Access & Browser Magic",
		Summary: "How browsers fetch missing certs, and why \"works in Chrome\" isn't enough.",
		Content: `
AIA — Authority Information Access & Browser Magic
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

AIA is an X.509 certificate extension that contains two important URLs:

  1. caIssuers — URL to download the issuing CA's certificate
     (the intermediate that signed this cert)
  2. OCSP — URL of the OCSP responder for revocation checks

Example (from a cert's extensions):
  Authority Information Access:
    CA Issuers - URI: http://certs.digicert.com/DigiCertSHA2EV.crt
    OCSP - URI: http://ocsp.digicert.com

──────────────────────────────────────────────────────
AIA CHASING — HOW BROWSERS FETCH MISSING INTERMEDIATES
──────────────────────────────────────────────────────

  When a server doesn't send the intermediate certificate, some
  clients can "chase" the AIA caIssuers URL to fetch the missing cert:

    1. Client receives the leaf cert from the server
    2. Leaf cert has AIA caIssuers → http://certs.example.com/intermediate.crt
    3. Client downloads the intermediate
    4. Client builds the chain: leaf → intermediate → root
    5. Connection succeeds [PASS]

  This is called "AIA chasing" or "AIA fetching."

──────────────────────────────────────────────────────
THE "WORKS IN CHROME BUT BREAKS EVERYWHERE ELSE" PROBLEM
──────────────────────────────────────────────────────

  Chrome (and most browsers) do AIA chasing automatically. So if your
  server is missing the intermediate cert, Chrome will silently fetch
  it and everything looks fine.

  But these clients do NOT do AIA chasing:
    [FAIL] curl / wget / libcurl-based tools
    [FAIL] OpenSSL CLI (openssl s_client)
    [FAIL] Python (requests, urllib3, httpx)
    [FAIL] Go (net/http)
    [FAIL] Java (HttpsURLConnection, OkHttp)
    [FAIL] Node.js (https module)
    [FAIL] Mobile apps (iOS URLSession, Android OkHttp)
    [FAIL] IoT devices and embedded systems
    [FAIL] API gateways and service mesh proxies

  These clients expect the server to send the complete chain. If the
  intermediate is missing, they fail with errors like:
    • "unable to get local issuer certificate"
    • "SSL certificate problem: unable to verify"
    • "PKIX path building failed"
    • "certificate verify failed"

  Tip: peep deliberately does NOT do AIA chasing — it shows you what
     non-browser clients see. If peep reports a missing intermediate,
     your server is broken for a large portion of the Internet.

──────────────────────────────────────────────────────
macOS KEYCHAIN & WINDOWS CRYPTOAPI MAGIC
──────────────────────────────────────────────────────

  macOS and Windows both have an extra layer of "helpful" OS behavior:
    • macOS Keychain caches intermediate certificates globally whenever
      Safari or another app fetches one via AIA.
    • Windows CryptoAPI (CertGetCertificateChain) automatically chases
      AIA caIssuers URLs over the network AND caches intermediates across
      applications.

  This means:
    • You visit a site in Safari or Edge → intermediate gets cached
    • Or Windows CryptoAPI silently fetches a missing intermediate via AIA
    • You think your server's chain is fine
    • You deploy to a Linux server / Docker container / CI / Java / Go /
      Python / curl client → BROKEN ("unable to get local issuer certificate")

  peep defeats silent OS chain-healing across ALL platforms. Even on
  multi-intermediate chains where macOS SecTrust or Windows CryptoAPI
  fills in a missing link behind the scenes, peep verifies that every
  intermediate used to reach the root CA was actually sent on the wire
  by the server. It also honors SSL_CERT_FILE and SSL_CERT_DIR consistently
  across Linux, macOS, Windows, AIX, and FreeBSD. What peep shows you is
  what strict clients on a clean box will see.

──────────────────────────────────────────────────────
WHY YOU CAN'T TRUST A ROOT CA FROM THE WIRE
──────────────────────────────────────────────────────

  Sometimes people ask: "If the server sends the root CA cert, why
  doesn't the client just trust it?"

  Because that would defeat the entire purpose of certificate security.

  Trust stores are curated lists of Root CAs maintained by:
    • Apple (macOS, iOS)
    • Microsoft (Windows)
    • Mozilla (Firefox, used by many Linux distros)
    • Google (Chrome Root Program)

  These vendors vet CAs through extensive audits (WebTrust, ETSI),
  require compliance with CA/Browser Forum Baseline Requirements,
  and can REMOVE CAs that misbehave (see: Symantec, WoSign, CNNIC).

  If any server could make a client trust a new Root CA just by
  sending it during a TLS handshake, an attacker could:
    1. Create their own Root CA
    2. Issue a cert for any domain (google.com, bank.example.com)
    3. MITM your connection and send their fake root + fake cert
    4. Your client would "trust" it → complete security failure

  This is why root CAs are NEVER trusted from the wire. They must
  be pre-installed in the OS trust store through a controlled process.

──────────────────────────────────────────────────────
THE CORRECT CHAIN COMPOSITION
──────────────────────────────────────────────────────

  What the server should send:

    [PASS] Leaf cert + Intermediate(s)

  What the server should NOT send:

    [FAIL] Leaf only (broken for non-AIA clients)
    [FAIL] Leaf + Root (missing intermediate, root is wasted bytes)
    [WARN] Leaf + Intermediate + Root (works, but root is dead weight)

  The root cert belongs in the trust store, not in the TLS handshake.

  Tip: When a server omits an intermediate certificate and embeds an
  Authority Information Access (AIA) CA Issuers URL, run:
    peep --explain <host>
  peep will print the exact sanitized curl + openssl command to fetch and
  convert the missing intermediate without silently trusting it on the wire.

  See also: peep docs chain, peep docs ocsp, peep docs crl
`,
	}
}

func topicGen() Topic {
	return Topic{
		Name:    "gen",
		Title:   "Certificate Generation (Beta) -- CSRs, Self-Signed, Bundles, Local CAs & Keys",
		Summary: "Generate CSRs, self-signed certs, bundles, local CAs, and keys offline (beta).",
		Content: `
Certificate Generation (Beta) -- Pure-Go PKI (No OpenSSL Runtime Required)
--------------------------------------------------------------------------

Status: Beta -- verify generated artifacts with 'peep <file>' and test in
non-production environments first.

peep gen creates PKCS#10 Certificate Signing Requests (CSRs), reusable
org/team Subject defaults (gen.yaml / gen.json), self-signed certificates,
server bundles (fullchain, HAProxy, DER, PKCS#12 -- including .p7b unpacking),
local Root/Intermediate CAs, CA-signed leaf certs, opt-in OS trust-store
entries, and standalone private keys using pure-Go cryptography -- no OpenSSL
config files or external runtime dependencies required.

SAFETY GUARANTEES:
  * Atomic restrictive writes for private keys, HAProxy combined PEMs, and
    PKCS#12 (.p12/.pfx) archives: created directly at mode 0600 via
    O_CREATE|O_EXCL on Unix (no chmod window) and restricted to Owner, SYSTEM,
    and Administrators NTFS ACLs on Windows.
  * Private key bytes are NEVER printed in default terminal summaries or
    --json output (use 'peep gen key --stdout' only when piping explicitly).
  * Existing files are never overwritten unless you pass --overwrite.
  * Offline by default -- only 'peep gen csr --from-live <host[:port]>' opens
    a TLS connection to clone a live endpoint's public certificate.
  * Generated CSRs, self-signed certs, and CA-signed leaves are automatically
    self-audited by peep's offline verification engine.

------------------------------------------------------
TRACK A -- EVERYDAY CSR WORKFLOWS (EXTERNAL & ENTERPRISE CAs)
------------------------------------------------------

1. Generate a PKCS#10 CSR ('peep gen csr'):
   Auto-generates a fresh 0600 private key unless -k/--key is provided,
   accepts DNS, IP, URI, and email SANs (or typed prefixes DNS:, IP:, URI:,
   email:), and immediately verifies Proof-of-Possession (PoP) and key match.
   Use --out-dir to write auto-derived files into a target directory or
   --key-out to choose an explicit private key path:

     peep gen csr api.example.com '*.api.example.com' 192.0.2.10 \
       -O "Example Corp" -C US

   Microsoft AD CS Web Enrollment (--adcs / --print-csr):
   --adcs prints copy-paste certsrv Additional Attributes (san:dns=...&
   ipaddress=...) and the clean CSR PEM block (also populates adcs_attributes
   and csr_pem in --json). --print-csr prints just the clean CSR PEM block:

     peep gen csr '*.apps.cluster.example.com' --team web --adcs
     peep gen csr api.example.com --print-csr

2. Reusable org defaults & team OU profiles ('peep gen init'):
   Scaffold ~/.config/peep/gen.yaml (Windows: %APPDATA%\peep\gen.yaml; pass
   --format json for gen.json) with shared C, ST, L, O, OU defaults and named
   team profiles (platform, web, app, sre):

     peep gen init
     peep gen csr '*.apps.cluster.example.com' --team web --adcs

   Override path via PEEP_GEN_CONFIG or --config <path>; bypass via
   --no-config. --subject-profile is an alias for --team. Supported across
   gen csr, gen self-signed, gen ca, and gen sign.
   Precedence (highest to lowest):
     1. Explicit CLI flags (--org, --ou, --alg, --adcs, etc.)
     2. Named team profile (--team / --subject-profile)
     3. Cloned certificate fields (--from-cert / --from-live)
     4. default: block in gen.yaml / gen.json

3. Renewal cloning (--from-live & --from-cert):
   Clone Subject, every SAN, and key algorithm directly from a live TLS
   endpoint (--from-live, honoring --sni/--connect-to/-P/-t) or from a local
   PEM/DER/.p7b cert (--from-cert) onto a freshly rotated 0600 key (weak
   < 2048-bit RSA or < 256-bit ECDSA keys upgrade automatically):

     peep gen csr --from-live apps.cluster.example.com:443 --adcs
     peep gen csr --from-cert ./current.pem -o renewal.csr

4. Inspect any CSR or PKCS#7 (.p7b/.p7c) chain offline:
   Verify CSR PoP signature, SANs, AD CS attributes, key strength, SPKI
   SHA-256 pin, and private-key match -- or audit an AD CS .p7b chain
   download offline before deploying:

     peep ./api.example.com.csr -k ./api.example.com.key --fail
     peep ./certnew.p7b -k ./wildcard.apps.cluster.example.com.key \
       --ca-bundle ./corp-root.pem --internal-ca

------------------------------------------------------
TRACK B -- SELF-SIGNED, BUNDLES, INTERNAL CAs, TRUST & STANDALONE KEYS
------------------------------------------------------

5. Self-signed certificates ('peep gen self-signed'):
   Supports --profile server (default), client, mtls, or code-signing, plus
   optional --crl-dp, --ocsp-url, --aia-url, --out-dir, and --key-out:

     peep gen self-signed localhost 127.0.0.1 ::1 --days 365
     peep gen self-signed svc.corp.example.com --profile mtls --days 90

6. Package server bundles & unpack .p7b ('peep gen bundle'):
   Accepts PEM, DER, or PKCS#7 (.p7b/.p7c, including AD CS indefinite-length
   BER exports) and builds wire-order PEM fullchains (root stripped by
   default), HAProxy combined PEMs (0600), raw DER leaf certs, or PKCS#12
   (.p12/.pfx, 0600) archives:

     peep gen bundle --cert ./certnew.p7b \
       --format fullchain -o ./fullchain.crt

     peep gen bundle --cert api-fullchain.pem --key api.key \
       --format haproxy -o haproxy.pem

     peep gen bundle --cert ./certnew.p7b \
       -k ./wildcard.apps.cluster.example.com.key \
       --format p12 --legacy --p12-password-env P12_PASS -o ./apps.pfx

   Note: Passing -k/--key explicitly with --format fullchain or --format der
   verifies that the private key matches the leaf certificate's public key
   and fails fast on mismatch (the private key is not written into fullchain
   or der output). Pass --legacy with --format p12 when targeting older
   Windows/IIS, Java keystores, or F5 BIG-IP devices that require 3DES/SHA-1
   instead of AES-256.

7. Local Root CA & Intermediate CA ('peep gen ca') + Signing ('peep gen sign'):
   Root CA defaults to 3650 days and pathlen:1. Passing --ca and --ca-key
   mints an Intermediate CA (default 1825 days, pathlen:0) with optional
   X.509 Name Constraints (--permitted-domain, --excluded-domain).
   'peep gen sign' enforces BasicConstraints CA:FALSE, writes a wire-order
   fullchain excluding the root CA (<host>-fullchain.pem, override via
   --fullchain-out), and verifies trust against the signing CA:

     peep gen ca "Corp Dev Root CA" -O "Example Corp"
     peep gen ca "Corp Dev Issuing CA" \
       --ca root-ca.pem --ca-key root-ca.key \
       --permitted-domain corp.example.com

     # One-step mint (leaf key + leaf cert + fullchain)
     peep gen sign api.corp.example.com \
       --ca intermediate-ca.pem --ca-key intermediate-ca.key --days 90

     # Sign an external CSR
     peep gen sign ./api.corp.example.com.csr \
       --ca intermediate-ca.pem --ca-key intermediate-ca.key

8. Opt-in OS trust-store install ('peep gen trust'):
   Installs or removes a local CA certificate (refuses end-entity leaf certs).
   Always preview with --dry-run first:

     peep gen trust install ./root-ca.pem --dry-run
     peep gen trust install ./root-ca.pem --user
     peep gen trust uninstall ./root-ca.pem --user

9. Standalone private keys ('peep gen key' -- advanced / special-case):
   Use when you need a standalone key outside CSR/cert generation (for
   example, pre-generating an encrypted CA key or pinning a key pair).
   Default algorithm is ecdsa-p256. Supported --alg values:
     ecdsa-p256 | ecdsa-p384 | ecdsa-p521 | ed25519 | rsa-2048 | rsa-3072 | rsa-4096

   Examples:
     peep gen key -o server.key
     peep gen key --alg rsa-3072 --encrypt --passphrase-env KEY_PASS -o ca.key
     peep gen key --alg ed25519 --pub-out server.pub -o server.key

   Key encoding:
     --key-format pkcs8   (default: PKCS#8 PRIVATE KEY PEM)
     --key-format legacy  (PKCS#1 RSA or SEC1 ECDSA PEM)
     --encrypt            (PKCS#8 PBES2 AES-256-CBC; passphrase via TTY,
                           --passphrase-env, or --passphrase-file)

  See also: peep docs certs, peep docs chain, peep docs acme
`,
	}
}

func topicACME() Topic {
	return Topic{
		Name:    "acme",
		Title:   "ACME Auto-Rotation (Beta) -- Public & Enterprise DNS-01, Vault, ARI & Live Verification",
		Summary: "Closed-loop ACME certificate automation with DNS-01, Vault, ARI, and rollback (beta).",
		Content: `
ACME Auto-Rotation (Beta) -- Closed-Loop Certificate Lifecycle
--------------------------------------------------------------

Status: Beta -- validate with 'peep acme test', '--staging', and '--dry-run'
before production cutover.

Most ACME clients focus on fetching and writing certificate files to disk,
leaving chain validation, reload confirmation, and rollback to external
wrapper scripts.

peep acme handles the full lifecycle in a single static binary: it resolves
credentials in memory, obtains the certificate, pre-audits the chain offline
before touching live files, deploys with archived backups, runs your reload
hook, probes the live TLS socket to confirm the exact new serial is on the
wire, and automatically rolls back if reload or verification fails.

------------------------------------------------------
1. QUICKSTART, ONE CONFIG FILE (YAML OR JSON) & PRESETS
------------------------------------------------------

Generate a validated starter config with 'peep acme init':
  Public / Cloud presets:
    letsencrypt-http01     Let's Encrypt production (HTTP-01 / webroot)
    letsencrypt-cloudflare Let's Encrypt production + Cloudflare DNS-01
    letsencrypt-route53    Let's Encrypt production + AWS Route 53 DNS-01
  Enterprise PKI presets:
    vault-infoblox-tsig    HashiCorp Vault PKI ACME + AppRole + Infoblox TSIG
    vault-infoblox-wapi    HashiCorp Vault PKI ACME + AppRole + Infoblox WAPI
    vault-msdns            HashiCorp Vault PKI ACME + Microsoft AD DNS

  Everyday public quickstart:
    peep acme init --preset letsencrypt-cloudflare \
      --domain example.com --domain '*.example.com' -o ./acme.yaml
    peep acme test -c ./acme.yaml
    peep acme issue -c ./acme.yaml

  Enterprise Vault PKI + Infoblox TSIG starter:
    peep acme init --preset vault-infoblox-tsig \
      --domain app.corp.example.com \
      --vault-addr https://vault.corp.example.com:8200 \
      --dns-host infoblox-grid.corp.example.com \
      --verify-target 127.0.0.1:443 \
      -o ./acme.yaml

Both YAML (.yaml/.yml) and JSON (.json) configs are supported natively via
-c/--config (or PEEP_ACME_CONFIG).

------------------------------------------------------
2. CHALLENGES & BUILT-IN CLOUD / ENTERPRISE DNS-01
------------------------------------------------------

Supported ACME challenges (--challenge):
  * http-01      Built-in ephemeral HTTP listener (:80 or --http-addr)
  * webroot      Write challenge token to an existing webroot directory
  * tls-alpn-01  Built-in TLS-ALPN-01 listener (:443 or --alpn-addr)
  * dns-01       Wildcard-capable automated TXT record management

Built-in DNS-01 providers (--dns / dns.provider):
  * cloudflare   Cloudflare DNS API v4
  * route53      AWS Route 53 (pure-Go SigV4 via AWS_ACCESS_KEY_ID +
                 AWS_SECRET_ACCESS_KEY, optional AWS_SESSION_TOKEN for STS,
                 supplied via env/config/vault://)
  * digitalocean DigitalOcean DNS API
  * gcloud       Google Cloud DNS (service account JWT)
  * infoblox     Infoblox NIOS WAPI REST API (supports --dns-view)
  * rfc2136      RFC 2136 Dynamic DNS with RFC 8945 TSIG (Infoblox, BIND, PowerDNS)
  * msdns        Microsoft Active Directory DNS (auto: PowerShell/Kerberos on
                 Windows, WinRM over HTTPS or RFC 2136 on Linux/macOS/AIX)
  * hook         External executable (--dns-hook, zero shell interpolation)
  * manual       Interactive TXT record prompt

Also supports CNAME alias delegation (--dns-alias) and authoritative TXT
propagation polling before triggering CA validation.

------------------------------------------------------
3. RFC 9773 ARI & THE 7-STAGE CLOSED-LOOP PIPELINE
------------------------------------------------------

peep acme automatically queries the CA's RFC 9773 ACME Renewal Information
(ARI) endpoint when advertised in the directory, allowing CAs to schedule
early renewals during mass revocations or incidents (pass --no-ari to disable),
falling back to configurable renew_before windows (default 33% of lifetime).

Every issuance and renewal runs 7 closed-loop stages:
  1. Pre-flight      Check local state, SAN drift, ARI window, renew_before
  2. Acquire         ACME registration/EAB, challenge solve, CSR finalize,
                     preferred_chain selection
  3. Offline Audit   Validate staged wire-order chain, trust store, SANs, and
                     private-key match before touching live files
  4. Atomic Swap     Archive previous generation (keep_backups), atomic-rename
                     new PEM, HAProxy combined PEM (0600), and PKCS#12 (0600)
  5. Reload Hook     Run timeout-bounded post_hook with PEEP_CERT_NAME,
                     PEEP_FULLCHAIN_PATH, PEEP_KEY_PATH, PEEP_SERIAL,
                     PEEP_DOMAINS, and PEEP_ACTION env vars
  6. Live Verify     Probe verify_target (TLS, STARTTLS, RDP, DB, etc.) and
                     confirm the exact new serial and healthy chain on wire
  7. Commit / Undo   Prune old backups and fire webhook -- OR automatically
                     restore the archived generation and re-run post_hook if
                     Stage 5 or Stage 6 fails

------------------------------------------------------
4. DAY-2 OPERATIONS: TEST, STATUS, ROLLBACK, DAEMON & SCHEDULE
------------------------------------------------------

  # 1. Pre-flight doctor (Vault auth, ACME/ARI, secret refs, DNS, audit log, hooks)
  peep acme test -c ./acme.yaml

  # 2. Issue or renew certificates
  peep acme issue -c ./acme.yaml
  peep acme renew -c ./acme.yaml --jitter 30m

  # 3. Live drift & expiry monitoring gate (exits 2 on failure/drift/threshold)
  peep acme status -c ./acme.yaml --live --fail --min-days 30

  # 4. Manual rollback or CA revocation
  peep acme rollback app.corp.example.com -c ./acme.yaml
  peep acme revoke app.corp.example.com -c ./acme.yaml --reason key-compromise

  # 5. Foreground daemon with Prometheus /metrics & /healthz
  peep acme daemon -c ./acme.yaml --interval 12h --jitter 30m \
    --metrics-addr 127.0.0.1:9108
  # Metrics: peep_acme_cert_expiry_seconds, peep_acme_live_match,
  #          peep_acme_renewals_total, peep_acme_errors_total

  # 6. OS-native renewal schedule (systemd, launchd, schtasks, or crontab)
  peep acme schedule install -c ./acme.yaml --user --dry-run
  peep acme schedule status -c ./acme.yaml --user
  peep acme schedule remove -c ./acme.yaml --user

------------------------------------------------------
5. IN-MEMORY HASHICORP VAULT & SECRET RESOLUTION
------------------------------------------------------

Any credential field (TSIG secret, Infoblox WAPI password, DNS API token,
ACME EAB HMAC, PKCS#12 export password) supports secret references:

  vault://<path>#<field>   Read directly from Vault (KV v1 & KV v2 auto-detected)
  env://<VAR_NAME>         Read from an environment variable
  file://<path>            Read from a bounded local secret file

Vault authentication methods (--vault-auth / vault.auth):
  * approle     RoleID + SecretID (vault.role_id/secret_id or VAULT_ROLE_ID/SECRET_ID)
  * token       VAULT_TOKEN, vault.token, or token_file (~/.vault-token)
  * kubernetes  Projected ServiceAccount JWT (vault.k8s_role / PEEP_VAULT_K8S_ROLE)
  * auto        Auto-detects AppRole, Kubernetes, or Token

Vault HA standby redirects: vault.follow_standby_redirects defaults to false;
set it to true only when targeting Vault HA standby nodes that return 307
HTTPS redirects to the active node (cross-origin redirects and https -> http
downgrades are always blocked).

Secrets are held strictly in memory, zeroed after use, never written to .ini
files, and never printed in CLI output, logs, or --json reports.

------------------------------------------------------
6. ACME-ONLY AUDIT LOGGING (peep_acme.log) & NON-ROOT CENTRAL HUB
------------------------------------------------------

ACME-only append-only audit log (peep_acme.log):
  * Default path: <state_dir>/peep_acme.log (parent dir 0750, file mode 0640,
    zero world access -- group-readable for Splunk/SIEM log forwarders).
  * Resolution order: --no-log -> --log-file -> defaults.log_file ->
    PEEP_ACME_LOG_FILE -> <state_dir>/peep_acme.log.
  * Passing a directory or trailing slash (e.g. /opt/peep-acme/logs/)
    automatically appends peep_acme.log.
  * Formats (--log-format / defaults.log_format):
      text   Single-line key=value logfmt (default; tail -f friendly)
      json   Single-line JSONL for Splunk/SIEM ingestion
  * Disable with --no-log per run, or "off", "none", or "/dev/null" in
    --log-file, defaults.log_file, or PEEP_ACME_LOG_FILE.
  * Strictly isolated to 'peep acme' commands (never touched by 'peep <host>',
    'peep scan', 'peep portscan', 'peep find-certs', or 'peep gen').
  * Every value is sanitized to strict 7-bit printable ASCII (ANSI/CRLF
    stripped, embedded PEM keys redacted) and zero secrets are ever logged.
  * 'peep acme test' verifies log writability non-destructively.

Non-root centralized certificate hub (svc-peep-acme + DNS-01):
  * With challenge: dns-01, no privileged ports (:80/:443) or sudo are needed.
    Store state in /opt/peep-acme/state (0700) and logs in
    /opt/peep-acme/logs/peep_acme.log (0640) owned by svc-peep-acme.
  * Unprivileged user timer (zero root runtime):
      sudo loginctl enable-linger svc-peep-acme
      peep acme schedule install -c /opt/peep-acme/acme.yaml --user
  * System-wide systemd unit dropping privileges to svc-peep-acme (emits
    User=, Group=, NoNewPrivileges=true, PrivateTmp=true):
      peep acme schedule install -c /opt/peep-acme/acme.yaml \
        --state-dir /opt/peep-acme/state \
        --log-file /opt/peep-acme/logs/peep_acme.log \
        --service-user svc-peep-acme --service-group svc-peep-acme --dry-run

  See also: peep docs gen, peep docs chain, peep docs troubleshooting
`,
	}
}
