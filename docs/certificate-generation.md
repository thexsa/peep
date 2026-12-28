# Certificate Generation & Offline CSR Playbook (`peep gen` — Beta)

> [!NOTE]
> **Beta Feature:** `peep gen` is currently in **Beta**. Verify generated keys, CSRs, certificates, and fullchains offline with `peep <file>`, preview OS trust-store changes with `peep gen trust ... --dry-run`, and validate in non-production environments first (for ACME workflows, use `peep acme test`, `--staging`, and `--dry-run`). Please share feedback or report bugs via [GitHub Issues](https://github.com/thexsa/peep/issues).

Pure-Go certificate and key generation with no OpenSSL configuration files required, running offline by default.

`peep gen` consolidates multi-step `openssl req`, `openssl x509`, `openssl pkcs7`, `openssl pkcs12`, `openssl ca`, `openssl genpkey`, and `mkcert` workflows into self-auditing single-binary commands.

---

## Table of Contents

- [Quick-Reference: OpenSSL / mkcert -> `peep gen`](#quick-reference-openssl--mkcert---peep-gen)
- [Security Guarantees & Output Controls](#security-guarantees--output-controls)
- [Track A — Everyday CSR Workflows (External & Enterprise CAs)](#track-a--everyday-csr-workflows-external--enterprise-cas)
  - [1. Certificate Signing Requests (`peep gen csr`)](#1-certificate-signing-requests-peep-gen-csr)
  - [2. Enterprise MS AD CS / OpenShift / F5 Workflow (`gen.yaml`, `--team`, `--adcs`, `--from-live`, `.p7b`)](#2-enterprise-ms-ad-cs--openshift--f5-workflow-genyaml---team---adcs---from-live-p7b)
  - [3. Renewal Cloning (`--from-cert` & `--from-live`)](#3-renewal-cloning---from-cert----from-live)
  - [4. Offline CSR Inspection & Key Verification (`peep ./app.csr`)](#4-offline-csr-inspection--key-verification-peep-appcsr)
- [Track B — Self-Signed Certs, Bundling, Internal CAs, OS Trust & Standalone Keys](#track-b--self-signed-certs-bundling-internal-cas-os-trust--standalone-keys)
  - [5. Self-Signed Certificates (`peep gen self-signed`)](#5-self-signed-certificates-peep-gen-self-signed)
  - [6. Packaging & Converting Server Bundles (`peep gen bundle`)](#6-packaging--converting-server-bundles-peep-gen-bundle)
  - [7. Internal Root & Intermediate CAs (`peep gen ca`) + Signing (`peep gen sign`)](#7-internal-root--intermediate-cas-peep-gen-ca--signing-peep-gen-sign)
    - [2-Tier Mini-PKI Walkthrough (Root -> Issuing CA -> Leaf)](#2-tier-mini-pki-walkthrough-root---issuing-ca---leaf)
    - [3-Tier Enterprise Mini-PKI Walkthrough (Root -> Policy CA -> Issuing CA -> Leaf)](#3-tier-enterprise-mini-pki-walkthrough-root---policy-ca---issuing-ca---leaf)
    - [Signing External CSRs vs. One-Step Leaf Minting](#signing-external-csrs-vs-one-step-leaf-minting)
    - [Verifying Signed Fullchains Offline](#verifying-signed-fullchains-offline)
  - [8. Opt-In OS Trust Store Management (`peep gen trust`)](#8-opt-in-os-trust-store-management-peep-gen-trust)
  - [9. Standalone Private Keys (`peep gen key`) — Advanced / Special-Case](#9-standalone-private-keys-peep-gen-key--advanced--special-case)

---

## Quick-Reference: OpenSSL / mkcert -> `peep gen`

| Equivalent OpenSSL / Tool Command | `peep` Equivalent | Key Difference |
|-----------------------------------|-------------------|----------------|
| `openssl req -new -newkey ec:... -addext "subjectAltName=DNS:api.example.com,IP:192.0.2.10" -subj "/CN=..." -out api.csr -keyout api.key` | `peep gen csr api.example.com 192.0.2.10 -O "Example Corp"` | Auto-classifies DNS/wildcard/IPv4/IPv6/URI/email SANs, verifies PoP + key match automatically |
| Maintained `openssl.cnf` per org/team with `[req_distinguished_name]` defaults | `peep gen init` + `peep gen csr '*.apps.cluster.example.com' --team web` | Reusable `~/.config/peep/gen.yaml` (or `gen.json` / `PEEP_GEN_CONFIG`) org Subject defaults (`C`, `ST`, `L`, `O`, `OU`) and named `--team` / `--subject-profile` presets across `csr`, `self-signed`, `ca`, and `sign` |
| Manually formatting `san:dns=...&ipaddress=...` for Microsoft AD CS `certsrv` + `cat app.csr` | `peep gen csr '*.apps.cluster.example.com' --team web --adcs` (or `--print-csr`) | Prints copy-paste MS AD CS `certsrv` Additional Attributes (`san:...`) and flush-left CSR PEM block to stdout (`adcs_attributes` + `csr_pem` in `--json`) |
| Manual `s_client` + ASN.1 parsing + keygen + `-addext` scripting | `peep gen csr --from-live apps.cluster.example.com:443 --adcs` | Probes the live TLS endpoint (honors `--sni`/`--connect-to`/`-P`), clones Subject, all SANs, and key algorithm onto a freshly rotated `0600` key (auto-upgrades weak `< 2048`-bit RSA / `< 256`-bit ECDSA) |
| `openssl x509 -x509toreq -in current.pem -signkey current.key -out renewal.csr` _(reuses key; needs OpenSSL 3 `-copy_extensions copy` for SANs)_ | `peep gen csr --from-cert ./current.pem -o renewal.csr` | Clones Subject, all SANs, and key algorithm from PEM/DER/`.p7b` with fresh key rotation by default |
| `openssl req -in app.csr -noout -text -verify` + modulus/pubkey comparison | `peep ./app.csr -k ./app.key --fail` | 100% offline PoP, SAN, AD CS attributes, key strength, CA:TRUE injection & private-key match check (exit `2` on fail) |
| `openssl req -x509 -newkey ec:... -days 365 -addext "subjectAltName=..." -out localhost.pem -keyout localhost.key` | `peep gen self-signed localhost 127.0.0.1 ::1 --days 365` | Enforces SANs on `server`/`mtls` profiles and runs offline self-audit |
| `openssl pkcs7 -print_certs -inform DER -in certnew.p7b -out chain.pem` + reorder, root removal & key check | `peep ./certnew.p7b -k ./app.key --ca-bundle ./corp-root.pem --internal-ca` & `peep gen bundle --cert ./certnew.p7b --format fullchain -o ./fullchain.crt` | Parses PEM/DER/indefinite-length BER `.p7b`/`.p7c` chains natively; verifies key match & trust offline; unpacks into wire-order `fullchain` (root stripped), `haproxy`, `der`, or `p12` (`--legacy`) |
| `cat leaf.pem inter.pem privkey.pem > haproxy.pem && chmod 600 haproxy.pem` | `peep gen bundle --cert leaf.pem --chain inter.pem -k privkey.pem --format haproxy -o haproxy.pem` | Auto-sorts wire order, verifies leaf/key match, writes atomically as `0600` |
| `openssl pkcs12 -export -legacy -in fullchain.pem -inkey app.key -out app.p12` | `peep gen bundle --cert fullchain.pem -k app.key --format p12 --legacy --p12-password-env P12_PASS -o app.p12` | Pure-Go modern AES-256 or `--legacy` 3DES/SHA-1 (mode `0600`) |
| `openssl x509 -in cert.pem -outform DER -out cert.der` | `peep gen bundle --cert cert.pem --format der -o cert.der` | Extracts wire-order leaf cert as raw ASN.1 DER (`0644`) |
| `openssl ca` + `openssl.cnf` + `index.txt` + `serial` + `v3_ca` sections | `peep gen ca "Example Corp Root CA"` & `peep gen ca "Example Corp Issuing CA" --ca root-ca.pem --ca-key root-ca.key` | No config files needed; 128-bit CSPRNG serials, RFC 7093 SKI/AKI, `pathlen`, critical Name Constraints |
| `openssl x509 -req -in app.csr -CA inter.pem -CAkey inter.key -CAcreateserial -extfile v3.ext -out app.pem` | `peep gen sign ./app.csr --ca intermediate-ca.pem --ca-key intermediate-ca.key --days 90` | Enforces `CA:FALSE`, outputs wire-order `fullchain.pem` excluding root, self-audits chain trust |
| `mkcert -install` | `peep gen trust install ./root-ca.pem --dry-run` (then remove `--dry-run`) | Explicit opt-in, refuses end-entity leaf certs, `--dry-run` preview & `--user` scope |
| `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server.key && chmod 600 server.key` | `peep gen key -o server.key` | Atomic mode `0600` write (`O_CREATE\|O_EXCL`), SPKI SHA-256 + pin summary |
| `openssl genrsa -aes256 -passout env:KEY_PASS -out ca.key 3072` | `peep gen key --alg rsa-3072 --encrypt --passphrase-env KEY_PASS -o ca.key` | Modern PKCS#8 PBES2 (PBKDF2-HMAC-SHA256 600k + AES-256-CBC); blocks `< 2048`-bit RSA |

---

## Security Guarantees & Output Controls

- **Offline by default:** `peep gen` and offline inspection (`peep ./app.csr`, `peep ./fullchain.pem`, `peep ./certnew.p7b`) never open network sockets or trigger background update checks — the sole exception is when you explicitly invoke `peep gen csr --from-live <host[:port]>` to read a live TLS endpoint's public certificate.
- **No-clobber by default:** Refuses to overwrite any existing file unless `--overwrite` is explicitly passed.
- **Atomic restrictive permissions:** On Unix, private keys, HAProxy combined bundles, and PKCS#12 archives are created directly at mode `0600` via `O_CREATE|O_EXCL` (no post-creation `chmod` window), `fsync`ed, and atomically linked/renamed into place. On Windows, those `0600` files receive an explicit Owner, `SYSTEM`, and `Administrators`-only NTFS DACL. Public certs, CSRs, public keys, and DER files use mode `0644`.
- **Zero private key leakage:** Private key bytes and passphrases are zeroed in memory (best-effort) after encoding/loading and are never emitted in terminal summaries or `--json` output (combining `--stdout` with `--json` is explicitly rejected).
- **Modern cryptography defaults:** Default key algorithm is `ecdsa-p256`; weak RSA (`< 2048` bits) is rejected; encrypted keys use RFC 5958/8018 PKCS#8 PBES2 (`PBKDF2-HMAC-SHA256`, 600,000 iterations, `AES-256-CBC`); serial numbers are cryptographically random 128-bit positive integers.
- **Output path flags:**
  - `-o` / `--out <path>`: explicit output path for the primary artifact (CSR, cert, CA cert, bundle, or key).
  - `--out-dir <dir>`: target directory for auto-derived output filenames across `gen csr`, `gen self-signed`, `gen ca`, and `gen sign`.
  - `--key-out <path>`: explicit output path for the auto-generated private key across `gen csr`, `gen self-signed`, `gen ca`, and `gen sign` (mutually exclusive with `-k`/`--key`).
  - `--fullchain-out <path>`: explicit output path for the wire-order fullchain produced by `peep gen sign` (defaults to `<host>-fullchain.pem`).

---

## Track A — Everyday CSR Workflows (External & Enterprise CAs)

Use Track A for everyday PKCS#10 Certificate Signing Requests submitted to public CAs (DigiCert, Sectigo, GlobalSign) or enterprise CAs (Microsoft AD CS, HashiCorp Vault PKI, EJBCA).

### 1. Certificate Signing Requests (`peep gen csr`)

`peep gen csr` accepts positional SANs and/or repeatable `--san` flags and **automatically classifies** each value:

| Input Example | Auto-Classified Type | Explicit Prefix Form |
|---------------|----------------------|----------------------|
| `api.example.com`, `*.api.example.com` | DNS SAN (IDN Punycode supported) | `DNS:api.example.com` |
| `192.0.2.10`, `2001:db8::10` | IP SAN (IPv4 & IPv6) | `IP:192.0.2.10` |
| `spiffe://cluster.local/ns/prod/sa/api` | URI SAN | `URI:spiffe://cluster.local/ns/prod/sa/api` |
| `ops@example.com` | Email SAN | `email:ops@example.com` |

**Subject DN flags:** `--cn` (defaults to primary DNS/IP SAN), `-O`/`--org`, `--ou`, `-C`/`--country`, `--state`, `-L`/`--locality`, `--serial-number`.

**Key & output handling:** Auto-generates a fresh `ecdsa-p256` key (`<stem>.key`, mode `0600`) unless `-k`/`--key` is supplied. Control file locations with `-o`/`--out`, `--key-out <path>`, and `--out-dir <dir>`. Encrypted existing keys can be unlocked with `--key-passphrase-env` or `--key-passphrase-file`. Newly generated keys can be encrypted with `--encrypt --passphrase-env <VAR>` (or `--passphrase-file`).

#### Example: Generate Multi-Type SAN CSR + Fresh Key

```bash
peep gen csr \
  api.example.com '*.api.example.com' 192.0.2.10 2001:db8::10 \
  spiffe://cluster.local/ns/prod/sa/api ops@example.com \
  -O "Example Corp" --ou "Platform Operations" -C US --state California -L "San Francisco"
```

**Terminal response:**

```text
  CSR GENERATED

    [PASS] CSR         -> api.example.com.csr (mode 0644)
    [PASS] Private Key -> api.example.com.key (mode 0600)

  Subject:           CN=api.example.com,OU=Platform Operations,O=Example Corp,L=San Francisco,ST=California,C=US
  DNS SANs:          api.example.com, *.api.example.com
  IP SANs:           192.0.2.10, 2001:db8::10
  URI SANs:          spiffe://cluster.local/ns/prod/sa/api
  Email SANs:        ops@example.com
  Key:               ECDSA P-256 (256 bits)
  SPKI SHA-256:      4A9E:C367:BA65:8F19:E4C6:F3D3:FEF4:9C5B:C8A8:0666:3655:D6E3:A248:25A7:ED94:D3FE
  PoP Signature:     [PASS] Valid
  Key Match:         [PASS] Private key (ECDSA P-256) matches CSR public key
```

#### Example: Reuse an Existing Private Key with `--json`

```bash
peep gen csr api.example.com --key api.example.com.key -O "Example Corp" -o api-reuse.csr --json
```

**JSON response (`--json`):**

```json
{
  "action": "gen-csr",
  "audit_status": "pass",
  "csr": {
    "common_name": "api.example.com",
    "dns_names": [
      "api.example.com"
    ],
    "key_bits": 256,
    "key_match": {
      "checked": true,
      "detail": "Private key (ECDSA P-256) matches CSR public key",
      "matched": true
    },
    "key_type": "ECDSA P-256",
    "public_key_pin": "Sp7DZ7pljxnkxvPT/vScW8ioBmY2Vdbjokglp+2U0/4=",
    "public_key_sha256": "4A9EC367BA658F19E4C6F3D3FEF49C5BC8A806663655D6E3A24825A7ED94D3FE",
    "signature_algorithm": "ECDSA-SHA256",
    "signature_valid": true,
    "subject": "CN=api.example.com,O=Example Corp"
  },
  "csr_path": "api-reuse.csr",
  "key_generated": false,
  "key_metadata": {
    "algorithm": "ecdsa-p256",
    "encrypted": false,
    "format": "pkcs8",
    "key_bits": 256,
    "key_type": "ECDSA P-256",
    "public_key_pin": "Sp7DZ7pljxnkxvPT/vScW8ioBmY2Vdbjokglp+2U0/4=",
    "public_key_sha256": "4A9EC367BA658F19E4C6F3D3FEF49C5BC8A806663655D6E3A24825A7ED94D3FE"
  },
  "key_path": "api.example.com.key"
}
```

---

### 2. Enterprise MS AD CS / OpenShift / F5 Workflow (`gen.yaml`, `--team`, `--adcs`, `--from-live`, `.p7b`)

Enterprise infrastructure teams requesting certificates from Microsoft Active Directory Certificate Services (AD CS Web Enrollment / `certsrv`) for OpenShift ingress routers, F5 BIG-IP virtual servers, nginx, or IIS typically repeat four steps: entering corporate Subject DNs (`C`, `ST`, `L`, `O`, `OU`), formatting `san:dns=...` Additional Attributes, checking the current live cert's SANs at renewal time, and converting AD CS's `.p7b` PKCS#7 download back into wire-order PEM or legacy PKCS#12.

`peep gen` handles the entire workflow with four integrated capabilities:

1. **Reusable org defaults & team OU profiles (`peep gen init`, `gen.yaml` / `gen.json`, `--team` / `--subject-profile`):**
   - Default path: `~/.config/peep/gen.yaml` on Unix/macOS/AIX or `%APPDATA%\peep\gen.yaml` on Windows (automatically falling back to `gen.json` if only `gen.json` exists).
   - Override path via `PEEP_GEN_CONFIG` or `--config <path>`, or bypass defaults completely with `--no-config`.
   - Supported across `peep gen csr`, `peep gen self-signed`, `peep gen ca`, and `peep gen sign`.
   - **Merge precedence (highest to lowest):**
     1. Explicit CLI flags (`--org`, `--ou`, `--alg`, `--adcs`, etc.)
     2. Named team profile (`--team` / `--subject-profile <name>`, case-insensitive)
     3. Cloned certificate fields (`--from-cert` / `--from-live`, or CSR Subject in `gen sign`)
     4. `default:` block in `gen.yaml` / `gen.json`
2. **Microsoft AD CS Web Enrollment helper (`--adcs`, `--print-csr`):**
   - `--adcs` (or `adcs: true` in a team profile) outputs copy-paste `san:dns=...&ipaddress=...&url=...&email=...` Additional Attributes and prints the flush-left CSR PEM block directly to stdout (and populates `adcs_attributes` + `csr_pem` in `--json`).
   - `--print-csr` prints just the clean CSR PEM block (and `csr_pem` in `--json`) for DigiCert, Sectigo, or web portals that do not use AD CS attributes.
3. **Live TLS endpoint cloning (`--from-live`):**
   - Connects directly to a live TLS endpoint (OpenShift route, F5 VIP, nginx, STARTTLS, etc.), extracts Subject, all SANs, and key algorithm, and generates a fresh `0600` private key + renewal CSR in one step.
4. **Native PKCS#7 (`.p7b` / `.p7c`) inspection & unpacking:**
   - Reads PEM (`BEGIN PKCS7` / `BEGIN CMS`), DER, and Microsoft AD CS indefinite-length BER `.p7b` / `.p7c` downloads directly in `peep ./certnew.p7b` and `peep gen bundle --cert ./certnew.p7b` (as well as `--chain`, `--from-cert`, `--ca`, and `--ca-chain`).

#### Copy-Paste Configuration Files (`gen.yaml` & `gen.json`)

**`~/.config/peep/gen.yaml`** (generated by `peep gen init`):

```yaml
# peep gen defaults & team OU profiles
# Default path: ~/.config/peep/gen.yaml (Windows: %APPDATA%\peep\gen.yaml)
# Override path via PEEP_GEN_CONFIG or --config <path>; bypass via --no-config.
#
# Precedence (highest to lowest):
#   1. Explicit CLI flags (--org, --ou, --alg, --adcs, etc.)
#   2. Named team profile (--team / --subject-profile <name>)
#   3. Cloned certificate fields (--from-cert / --from-live)
#   4. default: block below
#
# Example:
#   peep gen csr '*.apps.corp.example.com' apps.corp.example.com --team web --adcs

version: 1

default:
  country: US
  state: California
  locality: San Francisco
  org: Example Corp
  ou: Platform Operations
  alg: ecdsa-p256
  key_format: pkcs8

profiles:
  platform:
    ou: Platform Operations
  web:
    ou: Web Services
    adcs: true
  app:
    ou: Application Services
  sre:
    ou: Site Reliability
    alg: rsa-2048
```

**`~/.config/peep/gen.json`** (generated by `peep gen init --format json`):

```json
{
  "version": 1,
  "default": {
    "country": "US",
    "state": "California",
    "locality": "San Francisco",
    "org": "Example Corp",
    "ou": "Platform Operations",
    "alg": "ecdsa-p256",
    "key_format": "pkcs8"
  },
  "profiles": {
    "app": {
      "ou": "Application Services"
    },
    "platform": {
      "ou": "Platform Operations"
    },
    "sre": {
      "ou": "Site Reliability",
      "alg": "rsa-2048"
    },
    "web": {
      "ou": "Web Services",
      "adcs": true
    }
  }
}
```

#### Step 1 — Scaffold Org Defaults & Team OU Profiles (`peep gen init`)

```bash
peep gen init
```

**Terminal response:**

```text
  GEN DEFAULTS CONFIG CREATED

    [PASS] Config      -> ~/.config/peep/gen.yaml (mode 0644, 884 bytes)

  Format:            yaml
  Default Org:       Example Corp
  Default Loc:       San Francisco, California, US
  Team Profiles:     app, platform, sre, web

  Next Step:         Edit the file with your organization details, then run: peep gen csr '*.apps.corp.example.com' --team web --adcs
```

**JSON response (`peep gen init --json`):**

```json
{
  "action": "gen-init",
  "bytes": 884,
  "format": "yaml",
  "path": "~/.config/peep/gen.yaml",
  "profiles": [
    "app",
    "platform",
    "sre",
    "web"
  ]
}
```

_(On your machine, `path` resolves to your expanded home config path or `%APPDATA%\peep\gen.yaml` on Windows. Pass `--format json` or `-o ./gen.yaml` to customize the format or destination.)_

#### Step 2 — Generate an AD CS-Ready CSR with a Team Profile (`--team`, `--adcs`)

```bash
peep gen csr '*.apps.cluster.example.com' --team web --adcs
```

**Terminal response:**

```text
  CSR GENERATED

    [PASS] CSR         -> wildcard.apps.cluster.example.com.csr (mode 0644)
    [PASS] Private Key -> wildcard.apps.cluster.example.com.key (mode 0600)

  Team Profile:      web
  Subject:           CN=*.apps.cluster.example.com,OU=Web Services,O=Example Corp,L=San Francisco,ST=California,C=US
  DNS SANs:          *.apps.cluster.example.com
  AD CS Attributes:  san:dns=*.apps.cluster.example.com
  Key:               ECDSA P-256 (256 bits)
  SPKI SHA-256:      FAA5:956C:39A3:E5C7:D99A:25AF:D94B:3EAF:A24C:7EA5:A3F9:38E3:9539:2DE3:1EE5:4396
  PoP Signature:     [PASS] Valid
  Key Match:         [PASS] Private key (ECDSA P-256) matches CSR public key

-----BEGIN CERTIFICATE REQUEST-----
MIIBgjCCASgCAQAwgY0xCzAJBgNVBAYTAlVTMRMwEQYDVQQIDApDYWxpZm9ybmlh
MRYwFAYDVQQHDA1TYW4gRnJhbmNpc2NvMRUwEwYDVQQKDAxFeGFtcGxlIENvcnAx
FTATBgNVBAsMDFdlYiBTZXJ2aWNlczEjMCEGA1UEAwwaKi5hcHBzLmNsdXN0ZXIu
ZXhhbXBsZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARZd48btullcV4n
KReT30QVoSqBAOl43LYx2ZtxKXVkguZZ0Uxz2CBqYfk7sOSuM/wTMSD5rgzKFSu9
/CbgGbq6oDgwNgYJKoZIhvcNAQkOMSkwJzAlBgNVHREEHjAcghoqLmFwcHMuY2x1
c3Rlci5leGFtcGxlLmNvbTAKBggqhkjOPQQDAgNIADBFAiEA/Sj7WpFuxHTpouOe
kU7D6/WL0VUmQZhSCo0D9viN0hICICCrUOolPkYAvddVuFXIc5IwYqHCoHLuSf+p
EdawHfQ/
-----END CERTIFICATE REQUEST-----
```

**JSON response (`peep gen csr '*.apps.cluster.example.com' --team web --adcs --json`):**

```json
{
  "action": "gen-csr",
  "adcs_attributes": "san:dns=*.apps.cluster.example.com",
  "audit_status": "pass",
  "csr": {
    "adcs_attributes": "san:dns=*.apps.cluster.example.com",
    "common_name": "*.apps.cluster.example.com",
    "dns_names": [
      "*.apps.cluster.example.com"
    ],
    "key_bits": 256,
    "key_match": {
      "checked": true,
      "detail": "Private key (ECDSA P-256) matches CSR public key",
      "matched": true
    },
    "key_type": "ECDSA P-256",
    "public_key_pin": "+qWVbDmj5cfZmiWv2Us+r6JMfqWj+TjjlTkt4x7lQ5Y=",
    "public_key_sha256": "FAA5956C39A3E5C7D99A25AFD94B3EAFA24C7EA5A3F938E395392DE31EE54396",
    "signature_algorithm": "ECDSA-SHA256",
    "signature_valid": true,
    "subject": "CN=*.apps.cluster.example.com,OU=Web Services,O=Example Corp,L=San Francisco,ST=California,C=US"
  },
  "csr_path": "wildcard.apps.cluster.example.com.csr",
  "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\nMIIBgjCCASgCAQAwgY0xCzAJBgNVBAYTAlVTMRMwEQYDVQQIDApDYWxpZm9ybmlh\nMRYwFAYDVQQHDA1TYW4gRnJhbmNpc2NvMRUwEwYDVQQKDAxFeGFtcGxlIENvcnAx\nFTATBgNVBAsMDFdlYiBTZXJ2aWNlczEjMCEGA1UEAwwaKi5hcHBzLmNsdXN0ZXIu\nZXhhbXBsZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARZd48btullcV4n\nKReT30QVoSqBAOl43LYx2ZtxKXVkguZZ0Uxz2CBqYfk7sOSuM/wTMSD5rgzKFSu9\n/CbgGbq6oDgwNgYJKoZIhvcNAQkOMSkwJzAlBgNVHREEHjAcghoqLmFwcHMuY2x1\nc3Rlci5leGFtcGxlLmNvbTAKBggqhkjOPQQDAgNIADBFAiEA/Sj7WpFuxHTpouOe\nkU7D6/WL0VUmQZhSCo0D9viN0hICICCrUOolPkYAvddVuFXIc5IwYqHCoHLuSf+p\nEdawHfQ/\n-----END CERTIFICATE REQUEST-----\n",
  "key_generated": true,
  "key_metadata": {
    "algorithm": "ecdsa-p256",
    "encrypted": false,
    "format": "pkcs8",
    "key_bits": 256,
    "key_type": "ECDSA P-256",
    "public_key_pin": "+qWVbDmj5cfZmiWv2Us+r6JMfqWj+TjjlTkt4x7lQ5Y=",
    "public_key_sha256": "FAA5956C39A3E5C7D99A25AFD94B3EAFA24C7EA5A3F938E395392DE31EE54396"
  },
  "key_path": "wildcard.apps.cluster.example.com.key"
}
```

Paste the `BEGIN CERTIFICATE REQUEST` block into AD CS **Base-64-encoded certificate request** and paste the `AD CS Attributes` string into **Additional Attributes**. Use `--print-csr` when submitting to portals that only need the clean CSR PEM block.

#### Step 3 — Clone a Live Endpoint for Renewal (`--from-live`)

At renewal time, clone the running OpenShift router or F5 VIP directly — no existing PEM file required. `peep` dials the live endpoint (honoring `--sni`, `--connect-to`, `-P`, and `-t`), extracts Subject, every DNS/IP/URI/email SAN, and key algorithm (upgrading weak `< 2048`-bit RSA or `< 256`-bit ECDSA automatically), and generates a fresh `0600` private key + renewal CSR:

```bash
peep gen csr --from-live apps.cluster.example.com:443 --adcs
```

**Terminal response:**

```text
  CSR GENERATED

    [PASS] CSR         -> wildcard.apps.cluster.example.com.csr (mode 0644)
    [PASS] Private Key -> wildcard.apps.cluster.example.com.key (mode 0600)

  Cloned From:       apps.cluster.example.com:443
  Subject:           CN=*.apps.cluster.example.com,OU=Web Services,O=Example Corp,L=San Francisco,ST=California,C=US
  DNS SANs:          *.apps.cluster.example.com, apps.cluster.example.com
  IP SANs:           192.0.2.10
  AD CS Attributes:  san:dns=*.apps.cluster.example.com&dns=apps.cluster.example.com&ipaddress=192.0.2.10
  Key:               RSA (2048 bits)
  SPKI SHA-256:      A568:ECA5:9030:6A2F:BE0D:894F:B26A:F919:6E32:4A19:DAD5:F665:5A5B:1819:8598:189A
  PoP Signature:     [PASS] Valid
  Key Match:         [PASS] Private key (RSA 2048-bit) matches CSR public key

-----BEGIN CERTIFICATE REQUEST-----
MIIDKzCCAhMCAQAwgY0xCzAJBgNVBAYTAlVTMRMwEQYDVQQIDApDYWxpZm9ybmlh
MRYwFAYDVQQHDA1TYW4gRnJhbmNpc2NvMRUwEwYDVQQKDAxFeGFtcGxlIENvcnAx
...
-----END CERTIFICATE REQUEST-----
```

**JSON response (`peep gen csr --from-live apps.cluster.example.com:443 --adcs --json`):**

```json
{
  "action": "gen-csr",
  "adcs_attributes": "san:dns=*.apps.cluster.example.com\u0026dns=apps.cluster.example.com\u0026ipaddress=192.0.2.10",
  "audit_status": "pass",
  "cloned_from": "apps.cluster.example.com:443",
  "csr": {
    "adcs_attributes": "san:dns=*.apps.cluster.example.com\u0026dns=apps.cluster.example.com\u0026ipaddress=192.0.2.10",
    "common_name": "*.apps.cluster.example.com",
    "dns_names": [
      "*.apps.cluster.example.com",
      "apps.cluster.example.com"
    ],
    "ip_addresses": [
      "192.0.2.10"
    ],
    "key_bits": 2048,
    "key_match": {
      "checked": true,
      "detail": "Private key (RSA 2048-bit) matches CSR public key",
      "matched": true
    },
    "key_type": "RSA",
    "public_key_pin": "pWjspZAwai++DYlPsmr5GW4yShna1fZlWlsYGYWYGJo=",
    "public_key_sha256": "A568ECA590306A2FBE0D894FB26AF9196E324A19DAD5F6655A5B18198598189A",
    "signature_algorithm": "SHA256-RSA",
    "signature_valid": true,
    "subject": "CN=*.apps.cluster.example.com,OU=Web Services,O=Example Corp,L=San Francisco,ST=California,C=US"
  },
  "csr_path": "wildcard.apps.cluster.example.com.csr",
  "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\nMIIDKzCCAhMCAQAwgY0xCzAJBgNVBAYTAlVTMRMwEQYDVQQIDApDYWxpZm9ybmlh\nMRYwFAYDVQQHDA1TYW4gRnJhbmNpc2NvMRUwEwYDVQQKDAxFeGFtcGxlIENvcnAx\n...\n-----END CERTIFICATE REQUEST-----\n",
  "key_generated": true,
  "key_metadata": {
    "algorithm": "rsa-2048",
    "encrypted": false,
    "format": "pkcs8",
    "key_bits": 2048,
    "key_type": "RSA",
    "public_key_pin": "pWjspZAwai++DYlPsmr5GW4yShna1fZlWlsYGYWYGJo=",
    "public_key_sha256": "A568ECA590306A2FBE0D894FB26AF9196E324A19DAD5F6655A5B18198598189A"
  },
  "key_path": "wildcard.apps.cluster.example.com.key"
}
```

#### Step 4 — Inspect the Returned AD CS `.p7b` Chain Offline (`peep ./certnew.p7b`)

Download the issued chain from AD CS (**Download certificate chain** -> `certnew.p7b`) and audit it offline against your freshly generated private key and corporate Root CA before unpacking or deploying:

```bash
peep ./certnew.p7b \
  -k ./wildcard.apps.cluster.example.com.key \
  --ca-bundle ./corp-root.pem \
  --internal-ca
```

**Terminal response:**

```text
  Peeping at local file ./certnew.p7b
  Format: Local PKCS7 File
  Auditing the file on disk first. Your incident pager appreciates the courtesy.

  Verdict: Main Character Energy
  Someone's getting a raise. Or at least they should be.

  No issues found.

  [PASS] Key Match: Private key (ECDSA (P-256) 256-bit) matches leaf certificate public key
    Public key math checks out. nginx won't scream on reload today.
  CHAIN OF TRUST

  [PASS] Leaf *.apps.cluster.example.com
    Expires: 364 days (Dec 24, 2027)
    Covers: *.apps.cluster.example.com
    Key: ECDSA P-256
    Serial: 731EFAEE7C6AD3D4DB80305B50AFCC34
    SHA-256: CF6A:8419:F419:57C3:AE89:32A4:2C29:874B:2F8F:B863:81C6:AEF8:CDA7:7481:097B:73C5

    `- [PASS] Issuing CA Example Corp Issuing CA
       Expires: 1824 days (Dec 23, 2031)
       Key: ECDSA P-256
       Serial: 3A58BB9207C382E679D450F85BBB6405
       SHA-256: 604E:D98C:5DDF:B010:6C7D:501C:71F6:F872:385A:CA6C:97DA:59C2:E83C:BE30:452C:5295


  [PASS] Chain verified against custom CA bundle (./corp-root.pem) (Trusted Root: Example Corp Root CA)
         CA Store: ./corp-root.pem
         System trust store says this checks out. For once, something works.

  Scan completed in 0s
```

**JSON response (`peep ./certnew.p7b -k ./wildcard.apps.cluster.example.com.key --ca-bundle ./corp-root.pem --internal-ca --json`):**

```json
{
  "chain": {
    "certificates": [
      {
        "common_name": "*.apps.cluster.example.com",
        "days_remaining": 364,
        "depth": 0,
        "dns_names": [
          "*.apps.cluster.example.com"
        ],
        "expiry_grade": "pass",
        "fingerprint_sha256": "CF6A8419F41957C3AE8932A42C29874B2F8FB86381C6AEF8CDA77481097B73C5",
        "hostname_match": true,
        "is_ca": false,
        "is_wildcard": true,
        "issuer": "CN=Example Corp Issuing CA,O=Example Corp",
        "key_bits": 256,
        "key_type": "ECDSA P-256",
        "overall_grade": "pass",
        "role": "leaf",
        "serial_number": "731EFAEE7C6AD3D4DB80305B50AFCC34",
        "signature_algorithm": "ECDSA-SHA256",
        "subject": "CN=*.apps.cluster.example.com,OU=Web Services,O=Example Corp,L=San Francisco,ST=California,C=US"
      },
      {
        "common_name": "Example Corp Issuing CA",
        "days_remaining": 1824,
        "depth": 1,
        "expiry_grade": "pass",
        "fingerprint_sha256": "604ED98C5DDFB0106C7D501C71F6F872385ACA6C97DA59C2E83CBE30452C5295",
        "is_ca": true,
        "issuer": "CN=Example Corp Root CA,O=Example Corp",
        "key_bits": 256,
        "key_type": "ECDSA P-256",
        "overall_grade": "pass",
        "role": "intermediate",
        "serial_number": "3A58BB9207C382E679D450F85BBB6405",
        "signature_algorithm": "ECDSA-SHA256",
        "subject": "CN=Example Corp Issuing CA,O=Example Corp"
      }
    ],
    "chain_length": 2,
    "chain_order_correct": true,
    "custom_trust_store": true,
    "custom_trust_store_path": "./corp-root.pem",
    "overall_grade": "pass",
    "trust_store_verified": true,
    "trusted_root_name": "Example Corp Root CA"
  },
  "handshake": {
    "cipher_suite": "N/A (offline PKCS7 file)",
    "overall_grade": "pass",
    "tls_version": "N/A (offline PKCS7 file)"
  },
  "key_match": {
    "cert_key_bits": 256,
    "cert_key_type": "ECDSA P-256",
    "checked": true,
    "detail": "Private key (ECDSA (P-256) 256-bit) matches leaf certificate public key",
    "key_bits": 256,
    "key_type": "ECDSA (P-256)",
    "matched": true
  },
  "overall_status": "pass",
  "target": {
    "file": "./certnew.p7b",
    "host": "certnew.p7b",
    "ip": "local file",
    "port": "local",
    "probe_type": "file",
    "protocol": "Local PKCS7 File"
  },
  "verdicts": {
    "browser_verdict": "pass",
    "service_verdict": "pass"
  },
  "warnings": []
}
```

_(When an AD CS `.p7b` bundle also embeds the self-signed Root CA alongside the leaf and issuing CA, `peep` verifies the chain and flags the extra root as `[WARN] Unnecessary Root CA in Chain`; Step 5 below automatically strips the root when unpacking `--format fullchain`.)_

#### Step 5 — Unpack `.p7b` for OpenShift / nginx (`fullchain`) or F5 BIG-IP / IIS (`p12 --legacy`)

Unpack `certnew.p7b` directly into a wire-order PEM fullchain (leaf -> intermediate(s), root stripped automatically) for OpenShift Routes, Kubernetes TLS secrets, or nginx:

```bash
peep gen bundle \
  --cert ./certnew.p7b \
  --format fullchain \
  -o ./fullchain.crt
```

_(If you also pass `-k`/`--key` explicitly with `--format fullchain` or `--format der`, `peep gen bundle` verifies that the private key matches the leaf certificate's public key and fails fast on mismatch; the private key is still not written into the `fullchain` or `der` output.)_

**Terminal response (`--format fullchain`):**

```text
  BUNDLE CREATED

    [PASS] Output      -> ./fullchain.crt (mode 0644, 1661 bytes)

  Format:            fullchain
  Certificates:      2
  Include Root:      false
```

**JSON response (`--format fullchain --json`):**

```json
{
  "action": "gen-bundle",
  "bytes": 1661,
  "cert_count": 2,
  "format": "fullchain",
  "mode": "0644",
  "out_path": "./fullchain.crt"
}
```

Or build a legacy 3DES/SHA-1 PKCS#12 (`.pfx`) archive directly from the same 2-cert `certnew.p7b` for F5 BIG-IP, Windows IIS, or older Java keystores (written atomically with mode `0600`):

```bash
P12_PASS="changeit-strong-pass" \
  peep gen bundle \
    --cert ./certnew.p7b \
    -k ./wildcard.apps.cluster.example.com.key \
    --format p12 --legacy \
    --p12-password-env P12_PASS \
    -o ./wildcard.apps.cluster.example.com.pfx
```

**Terminal response (`--format p12 --legacy`):**

```text
  BUNDLE CREATED

    [PASS] Output      -> ./wildcard.apps.cluster.example.com.pfx (mode 0600, 1796 bytes)

  Format:            p12
  Certificates:      2
  PKCS#12 Profile:   legacy-3des
```

**JSON response (`--format p12 --legacy --json`):**

```json
{
  "action": "gen-bundle",
  "bytes": 1796,
  "cert_count": 2,
  "format": "p12",
  "mode": "0600",
  "out_path": "./wildcard.apps.cluster.example.com.pfx",
  "p12_profile": "legacy-3des"
}
```

---

### 3. Renewal Cloning (`--from-cert` & `--from-live`)

Avoid missed SANs during manual CA renewals by cloning the full Subject DN, every SAN (DNS, IP, URI, Email), and the key algorithm from either:
- an existing local PEM, DER, or PKCS#7 (`.p7b`/`.p7c`) certificate via `--from-cert <path>`, or
- a live TLS endpoint directly via `--from-live <host[:port]>` (honoring global `--sni`, `--connect-to`, `-P`/`--proto`, and `-t`/`--timeout`).

Unlike `openssl x509 -x509toreq` (which reuses the existing key and requires OpenSSL 3 `-copy_extensions copy` to preserve SANs), `peep gen csr` generates a freshly rotated `0600` private key matching the source certificate's algorithm (automatically upgrading weak `< 2048`-bit RSA keys to `rsa-2048` and `< 256`-bit ECDSA curves to `ecdsa-p256` with an `[INFO]` note). Pass additional `--san`, `--team`, or Subject flags to append SANs or override specific fields. (`--from-cert` and `--from-live` are mutually exclusive.)

```bash
peep gen csr --from-cert ./current.pem --san staging.example.com -o renewal.csr
```

**Terminal response:**

```text
  CSR GENERATED

    [PASS] CSR         -> renewal.csr (mode 0644)
    [PASS] Private Key -> renewal.key (mode 0600)

  Cloned From:       ./current.pem
  Subject:           CN=api.example.com
  DNS SANs:          api.example.com, staging.example.com
  Key:               ECDSA P-256 (256 bits)
  SPKI SHA-256:      76BB:B3D8:1698:E05A:75BE:A77A:F5B9:DA64:BF15:EA50:92C7:1C2D:F064:5431:06BC:E220
  PoP Signature:     [PASS] Valid
  Key Match:         [PASS] Private key (ECDSA P-256) matches CSR public key
```

For a full live-endpoint renewal example with `--from-live` and Microsoft AD CS `--adcs`, see [Section 2 (Enterprise MS AD CS / OpenShift / F5 Workflow)](#2-enterprise-ms-ad-cs--openshift--f5-workflow-genyaml---team---adcs---from-live-p7b) above.

---

### 4. Offline CSR Inspection & Key Verification (`peep ./app.csr`)

Pass any PEM or DER PKCS#10 CSR directly to `peep` (no subcommand needed). `peep` verifies:
- Cryptographic Proof-of-Possession (PoP) signature
- Presence of Subject Alternative Names (warns on CN-only CSRs) and ready-to-paste MS AD CS `Additional Attributes` (`san:...`)
- Public key strength (`RSA >= 2048`, `ECDSA >= P-256`, `Ed25519`) and signature algorithm strength
- Malicious or accidental `BasicConstraints CA:TRUE` CSR extension requests
- Exact public-key match against `-k` / `--key`

Combine with `--fail` in CI/CD pipelines to exit with code `2` if PoP fails or the private key does not match.

#### Example: Inspect CSR & Verify Private Key Match (Pass)

```bash
peep ./api.example.com.csr -k ./api.example.com.key
```

**Terminal response:**

```text
  Peeping at local CSR ./api.example.com.csr
  Format: Local PKCS#10 Certificate Signing Request
  Status: [PASS]

  CSR DETAILS

  Subject:           CN=api.example.com,OU=Platform Operations,O=Example Corp,L=San Francisco,ST=California,C=US
  Common Name:       api.example.com
  DNS SANs:          api.example.com, *.api.example.com
  IP SANs:           192.0.2.10, 2001:db8::10
  URI SANs:          spiffe://cluster.local/ns/prod/sa/api
  Email SANs:        ops@example.com
  AD CS Attributes:  san:dns=api.example.com&dns=*.api.example.com&ipaddress=192.0.2.10&ipaddress=2001:db8::10&url=spiffe://cluster.local/ns/prod/sa/api&email=ops@example.com
  Key:               ECDSA P-256 (256 bits)
  SPKI SHA-256:      4A9E:C367:BA65:8F19:E4C6:F3D3:FEF4:9C5B:C8A8:0666:3655:D6E3:A248:25A7:ED94:D3FE
  SPKI Pin:          pin-sha256=Sp7DZ7pljxnkxvPT/vScW8ioBmY2Vdbjokglp+2U0/4=
  Signature Alg:     ECDSA-SHA256
  PoP Signature:     [PASS] Valid proof-of-possession signature
  Key Match:         [PASS] Private key (ECDSA P-256) matches CSR public key
```

**JSON response (`peep ./api.example.com.csr -k ./api.example.com.key --json`):**

```json
{
  "adcs_attributes": "san:dns=api.example.com\u0026dns=*.api.example.com\u0026ipaddress=192.0.2.10\u0026ipaddress=2001:db8::10\u0026url=spiffe://cluster.local/ns/prod/sa/api\u0026email=ops@example.com",
  "common_name": "api.example.com",
  "dns_names": [
    "api.example.com",
    "*.api.example.com"
  ],
  "email_addresses": [
    "ops@example.com"
  ],
  "file": "./api.example.com.csr",
  "ip_addresses": [
    "192.0.2.10",
    "2001:db8::10"
  ],
  "key_bits": 256,
  "key_match": {
    "checked": true,
    "detail": "Private key (ECDSA P-256) matches CSR public key",
    "matched": true
  },
  "key_type": "ECDSA P-256",
  "public_key_pin": "Sp7DZ7pljxnkxvPT/vScW8ioBmY2Vdbjokglp+2U0/4=",
  "public_key_sha256": "4A9EC367BA658F19E4C6F3D3FEF49C5BC8A806663655D6E3A24825A7ED94D3FE",
  "signature_algorithm": "ECDSA-SHA256",
  "signature_valid": true,
  "status": "pass",
  "subject": "CN=api.example.com,OU=Platform Operations,O=Example Corp,L=San Francisco,ST=California,C=US",
  "type": "csr",
  "uris": [
    "spiffe://cluster.local/ns/prod/sa/api"
  ]
}
```

#### Example: CI Gate Catching a Key Mismatch (`--fail`, Exit Code `2`)

```bash
peep ./api.example.com.csr -k ./wrong.key --fail
echo "exit=$?"
```

**Terminal response:**

```text
  Peeping at local CSR ./api.example.com.csr
  Format: Local PKCS#10 Certificate Signing Request
  Status: [FAIL]

  CSR DETAILS

  Subject:           CN=api.example.com,OU=Platform Operations,O=Example Corp,L=San Francisco,ST=California,C=US
  Common Name:       api.example.com
  DNS SANs:          api.example.com, *.api.example.com
  IP SANs:           192.0.2.10, 2001:db8::10
  URI SANs:          spiffe://cluster.local/ns/prod/sa/api
  Email SANs:        ops@example.com
  AD CS Attributes:  san:dns=api.example.com&dns=*.api.example.com&ipaddress=192.0.2.10&ipaddress=2001:db8::10&url=spiffe://cluster.local/ns/prod/sa/api&email=ops@example.com
  Key:               ECDSA P-256 (256 bits)
  SPKI SHA-256:      4A9E:C367:BA65:8F19:E4C6:F3D3:FEF4:9C5B:C8A8:0666:3655:D6E3:A248:25A7:ED94:D3FE
  SPKI Pin:          pin-sha256=Sp7DZ7pljxnkxvPT/vScW8ioBmY2Vdbjokglp+2U0/4=
  Signature Alg:     ECDSA-SHA256
  PoP Signature:     [PASS] Valid proof-of-possession signature
  Key Match:         [FAIL] Private key (ECDSA P-256) does NOT match CSR public key (ECDSA P-256)
exit=2
```

---

## Track B — Self-Signed Certs, Bundling, Internal CAs, OS Trust & Standalone Keys

Use Track B for local dev HTTPS, mTLS test harnesses, server bundle conversion, internal 2-tier/3-tier PKIs, opt-in OS trust management, and standalone private keys.

### 5. Self-Signed Certificates (`peep gen self-signed`)

#### Supported Profiles (`--profile`)

| `--profile` | Key Usage | Extended Key Usage | Identity Requirement |
|-------------|-----------|--------------------|----------------------|
| `server` _(default)_ | `DigitalSignature` (+ `KeyEncipherment` for RSA) | `ServerAuth` | At least one DNS or IP SAN required |
| `client` | `DigitalSignature` | `ClientAuth` | At least one SAN or `--cn` |
| `mtls` | `DigitalSignature` (+ `KeyEncipherment` for RSA) | `ServerAuth`, `ClientAuth` | At least one DNS or IP SAN required |
| `code-signing` | `DigitalSignature` | `CodeSigning` | Subject `--cn` or SAN |

All generated self-signed certificates carry `BasicConstraints CA:FALSE`, a 5-minute clock-skew backdate on `NotBefore`, a 128-bit random serial number, RFC 7093 SKI/AKI, and optional `--crl-dp`, `--ocsp-url`, and `--aia-url` extensions. Use `--out-dir <dir>` or `--key-out <path>` to control output file locations. Every run finishes with an automatic offline self-audit confirming SANs, validity, and private-key match.

#### Example: Generate Local Dev mTLS Certificate (`--days 365`)

```bash
peep gen self-signed localhost 127.0.0.1 ::1 --profile mtls --days 365 -O "Example Dev"
```

**Terminal response:**

```text
  SELF-SIGNED CERTIFICATE GENERATED

    [PASS] Certificate -> localhost.pem (mode 0644)
    [PASS] Private Key -> localhost.key (mode 0600)

  Subject:           CN=localhost,O=Example Dev
  Profile:           mtls
  DNS SANs:          localhost
  IP SANs:           127.0.0.1, ::1
  Serial:            DA97BC735AE14F396B6F974FA2A977C8
  Valid Until:       2027-12-24 06:30 UTC (364 days)
  Key:               ECDSA P-256 (256 bits)
  SHA-256:           3E51:66A7:9921:CA6E:547C:1891:3F97:3331:7459:D669:1907:FA3C:A1D1:130E:A8B4:29A6
  Self-Audit:        [PASS] Certificate parsed, SANs & validity verified
  Key Match:         [PASS] Private key (ECDSA (P-256) 256-bit) matches leaf certificate public key
```

#### Example: Self-Signed JSON Output

```bash
peep gen self-signed api.example.com --days 90 -o ss-api.pem --json
```

**JSON response (`--json`):**

```json
{
  "action": "gen-self-signed",
  "audit_status": "pass",
  "cert_path": "ss-api.pem",
  "days_remaining": 89,
  "key_generated": true,
  "key_match": {
    "cert_key_bits": 256,
    "cert_key_type": "ECDSA P-256",
    "checked": true,
    "detail": "Private key (ECDSA (P-256) 256-bit) matches leaf certificate public key",
    "key_bits": 256,
    "key_type": "ECDSA (P-256)",
    "matched": true
  },
  "key_metadata": {
    "algorithm": "ecdsa-p256",
    "encrypted": false,
    "format": "pkcs8",
    "key_bits": 256,
    "key_type": "ECDSA P-256",
    "public_key_pin": "Q9+u4AcBpvYxVhVEkKZSK1mO1fNBy68fz//Zdb7VUro=",
    "public_key_sha256": "43DFAEE00701A6F63156154490A6522B598ED5F341CBAF1FCFFFD975BED552BA"
  },
  "key_path": "ss-api.key",
  "not_after": "2027-03-24T06:30:08Z",
  "not_before": "2026-12-24T06:30:08Z",
  "profile": "server",
  "sans": {
    "dns_names": [
      "api.example.com"
    ]
  },
  "serial": "6C55E1DD45E29565891CBB1E45B3E508",
  "sha256_fingerprint": "28D9282E165575A27CDA66558BA72D24D91F9FF8827D6FF589A9634F5AB781EC",
  "subject": "CN=api.example.com"
}
```

---

### 6. Packaging & Converting Server Bundles (`peep gen bundle`)

`peep gen bundle` accepts PEM, DER, or PKCS#7 (`.p7b`/`.p7c`, including Microsoft AD CS indefinite-length BER exports) certificates (`--cert`, optional extra `--chain`) and an optional private key (`-k` / `--key`, supporting `--key-passphrase-env` / `--key-passphrase-file`), automatically sorts certificates into RFC 5246/8446 wire order, rejects unlinked/mismatched intermediates or mismatched keys, and writes the target format atomically.

> **Explicit `-k`/`--key` with `fullchain` or `der`:** Private keys are only written into `haproxy` and `p12` outputs. If you pass `-k`/`--key` explicitly with `--format fullchain` or `--format der`, `peep gen bundle` performs leaf-to-key public-key match verification and fails fast on mismatch (without including key material in the output file).

| `--format` | Output Content | File Mode | Extra Flags |
|------------|----------------|-----------|-------------|
| `fullchain` _(default)_ | Wire-order PEM (`leaf -> intermediate(s)`), root excluded | `0644` | `--include-root` to retain self-signed root; optional `-k` for key-match verification |
| `haproxy` | Wire-order fullchain PEM + PKCS#8 private key | `0600` | Requires `-k`/`--key` |
| `der` | Raw ASN.1 DER leaf certificate | `0644` | Optional `-k` for key-match verification |
| `p12` _(aliases: `pkcs12`, `pfx`)_ | PKCS#12 archive (leaf + CA chain + private key) | `0600` | `--p12-password-env`, `--p12-password-file`, `--legacy` (3DES/SHA-1 for Windows IIS / Java / F5), `--p12-passwordless` |

#### Example: Auto-Reorder Fullchain, HAProxy Combined PEM, DER & PKCS#12

```bash
# 1. Reorder an arbitrary or reversed cert bundle into wire-order fullchain.pem
peep gen bundle --cert reversed-bundle.pem --format fullchain -o fullchain.pem

# 2. Combined HAProxy PEM (mode 0600)
peep gen bundle \
  --cert api.corp.example.com-fullchain.pem \
  --key api.corp.example.com.key \
  --format haproxy -o haproxy.pem

# 3. Raw ASN.1 DER leaf certificate (mode 0644)
peep gen bundle --cert api.corp.example.com-fullchain.pem --format der -o api.der

# 4. Modern AES-256 PKCS#12 archive (mode 0600)
P12_PASS="changeit-strong-pass" \
  peep gen bundle \
    --cert api.corp.example.com-fullchain.pem \
    --key api.corp.example.com.key \
    --format p12 --p12-password-env P12_PASS -o api-modern.p12

# 5. Legacy 3DES/SHA-1 PKCS#12 for older Windows IIS, Java keytool, or F5 BIG-IP
P12_PASS="changeit-strong-pass" \
  peep gen bundle \
    --cert api.corp.example.com-fullchain.pem \
    --key api.corp.example.com.key \
    --format p12 --p12-password-env P12_PASS --legacy -o api-legacy.pfx

# 6. Passwordless PKCS#12 (unencrypted, mode 0600)
peep gen bundle \
  --cert api.corp.example.com-fullchain.pem \
  --key api.corp.example.com.key \
  --format p12 --p12-passwordless -o api-nopass.p12
```

**Terminal response (HAProxy):**

```text
  BUNDLE CREATED

    [PASS] Output      -> haproxy.pem (mode 0600, 1747 bytes)

  Format:            haproxy
  Certificates:      2
```

**Terminal response (Legacy PKCS#12):**

```text
  BUNDLE CREATED

    [PASS] Output      -> api-legacy.pfx (mode 0600, 1584 bytes)

  Format:            p12
  Certificates:      2
  PKCS#12 Profile:   legacy-3des
```

**JSON response (`--format p12 --json`):**

```json
{
  "action": "gen-bundle",
  "bytes": 1746,
  "cert_count": 2,
  "format": "p12",
  "mode": "0600",
  "out_path": "api-modern.p12",
  "p12_profile": "modern-aes256"
}
```

---

### 7. Internal Root & Intermediate CAs (`peep gen ca`) + Signing (`peep gen sign`)

`peep gen ca` enforces X.509 CA constraints by default:
- **Root CA** (default when `--ca` is omitted): `CA:TRUE`, `KeyUsage: CertSign | CRLSign`, default `--days 3650`, default `--pathlen 1`.
- **Intermediate CA** (when `--ca` and `--ca-key` are supplied): `CA:TRUE`, default `--days 1825`, default `--pathlen 0`, parent `pathlen` strictly enforced, writes both `intermediate-ca.pem` and `ca-chain.pem`.
- **Name Constraints:** Pass repeatable `--permitted-domain` and/or `--excluded-domain` to mark critical X.509 Name Constraints (e.g., restricting an issuing CA strictly to `.corp.example.com`).
- **Encrypted CA keys:** Protect Root/Intermediate keys with `--encrypt --passphrase-env CA_PASS`, and unlock parent keys during signing with `--ca-key-passphrase-env` or `--ca-key-passphrase-file`.
- **Leaf CA:FALSE enforcement:** `peep gen sign` never copies raw CSR extensions verbatim; `BasicConstraintsValid=true` and `IsCA=false` are always enforced on signed leaf certificates. Use `--out-dir <dir>`, `--key-out <path>`, and `--fullchain-out <path>` to control output locations.

#### 2-Tier Mini-PKI Walkthrough (Root -> Issuing CA -> Leaf)

**Step 1 — Mint the Root CA (default `pathlen:1`, 10 years):**

```bash
peep gen ca "Example Corp Root CA" -O "Example Corp" --days 3650
```

**Terminal response:**

```text
  ROOT CA GENERATED

    [PASS] CA Cert     -> root-ca.pem (mode 0644)
    [PASS] Private Key -> root-ca.key (mode 0600)

  Subject:           CN=Example Corp Root CA,O=Example Corp
  Issuer:            CN=Example Corp Root CA,O=Example Corp
  Serial:            93D0F1F26E839A0479C26461BE3A5BB6
  Valid Until:       2036-12-21 06:30 UTC (3649 days)
  Constraints:       CA:TRUE, pathlen:1
  Key:               ECDSA P-256 (256 bits)
  SHA-256:           A846:21D7:77D3:20B2:4AC4:8A1B:127E:0F17:03EC:266C:EB58:EBD9:CC14:C6BB:83FB:0F7B
  Self-Audit:        [PASS] CA constraints & signature verified
  Key Match:         [PASS] Private key (ECDSA (P-256) 256-bit) matches leaf certificate public key
```

**Step 2 — Mint a Name-Constrained Intermediate CA (`pathlen:0`, restricted to `.corp.example.com`):**

```bash
peep gen ca "Example Corp Issuing CA" \
  --ca root-ca.pem --ca-key root-ca.key \
  -O "Example Corp" --days 1825 --pathlen 0 \
  --permitted-domain .corp.example.com
```

**Terminal response:**

```text
  INTERMEDIATE CA GENERATED

    [PASS] CA Cert     -> intermediate-ca.pem (mode 0644)
    [PASS] Private Key -> intermediate-ca.key (mode 0600)
    [PASS] CA Chain    -> ca-chain.pem (mode 0644)

  Subject:           CN=Example Corp Issuing CA,O=Example Corp
  Issuer:            CN=Example Corp Root CA,O=Example Corp
  Serial:            7857B094A8C2F4FDE4CD8A2409A7ECC
  Valid Until:       2031-12-23 06:30 UTC (1824 days)
  Constraints:       CA:TRUE, pathlen:0
  Permitted DNS:     .corp.example.com
  Key:               ECDSA P-256 (256 bits)
  SHA-256:           0A1C:28C0:6866:4DA9:5C23:7B59:D74F:E7CE:A107:65CE:0AAF:F5E9:3B55:2107:3D42:4439
  Self-Audit:        [PASS] CA constraints & signature verified
  Key Match:         [PASS] Private key (ECDSA (P-256) 256-bit) matches leaf certificate public key
```

**Step 3 — Mint a Leaf Certificate + Wire-Order Fullchain in One Step:**

```bash
peep gen sign api.corp.example.com '*.corp.example.com' \
  --ca intermediate-ca.pem --ca-key intermediate-ca.key --days 90
```

**Terminal response:**

```text
  CERTIFICATE SIGNED

    [PASS] Leaf Cert   -> api.corp.example.com.pem (mode 0644)
    [PASS] Fullchain   -> api.corp.example.com-fullchain.pem (2 cert(s), wire order, root excluded)
    [PASS] Private Key -> api.corp.example.com.key (mode 0600)

  Subject:           CN=api.corp.example.com
  Issuer:            CN=Example Corp Issuing CA,O=Example Corp
  Profile:           server
  DNS SANs:          api.corp.example.com, *.corp.example.com
  Serial:            D9698621906743EB833B53FA672EAC6B
  Valid Until:       2027-03-24 06:30 UTC (89 days)
  SHA-256:           B44B:C5C3:F915:5F1F:E393:E379:A20B:2A92:1039:38A7:D142:738B:033A:58BD:1433:AE41
  Chain Order:       [PASS] Wire order verified (root excluded)
  CA Trust:          [PASS] Verified against signing CA
  Key Match:         [PASS] Private key (ECDSA (P-256) 256-bit) matches leaf certificate public key
```

**JSON response (`peep gen sign web.corp.example.com --ca intermediate-ca.pem --ca-key intermediate-ca.key --days 90 --json`):**

```json
{
  "action": "gen-sign",
  "audit_status": "pass",
  "cert_path": "web.corp.example.com.pem",
  "chain_length": 2,
  "chain_order_correct": true,
  "days_remaining": 89,
  "fullchain_path": "web.corp.example.com-fullchain.pem",
  "issuer": "CN=Example Corp Issuing CA,O=Example Corp",
  "key_generated": true,
  "key_match": {
    "cert_key_bits": 256,
    "cert_key_type": "ECDSA P-256",
    "checked": true,
    "detail": "Private key (ECDSA (P-256) 256-bit) matches leaf certificate public key",
    "key_bits": 256,
    "key_type": "ECDSA (P-256)",
    "matched": true
  },
  "key_metadata": {
    "algorithm": "ecdsa-p256",
    "encrypted": false,
    "format": "pkcs8",
    "key_bits": 256,
    "key_type": "ECDSA P-256",
    "public_key_pin": "6QEnEYXJhlEtyqnfTcS9aMUdrkPK4u4TU1+7UPlsjGc=",
    "public_key_sha256": "E901271185C986512DCAA9DF4DC4BD68C51DAE43CAE2EE13535FBB50F96C8C67"
  },
  "key_path": "web.corp.example.com.key",
  "mode": "direct",
  "not_after": "2027-03-24T06:30:08Z",
  "not_before": "2026-12-24T06:30:08Z",
  "profile": "server",
  "sans": {
    "dns_names": [
      "web.corp.example.com"
    ]
  },
  "serial": "82D7D8E230B945466C378342FBFBD0D4",
  "sha256_fingerprint": "2B22AE4016C79BEC6F06A1074EC7417E50CEB6C46FD6DD7FB2D6F2FE63470BEE",
  "subject": "CN=web.corp.example.com",
  "trust_verified": true
}
```

#### 3-Tier Enterprise Mini-PKI Walkthrough (Root -> Policy CA -> Issuing CA -> Leaf)

For offline Root -> Policy CA -> online Issuing CA hierarchies, set `--pathlen 2` on the Root, `--pathlen 1` on the Policy CA, and `--pathlen 0` on the Issuing CA, then pass `--ca-chain policy-ca.pem` (or `--ca issuing-ca-chain.pem`) when signing leaf certificates so `fullchain.pem` carries all three non-root certs in wire order (`[Leaf, Issuing CA, Policy CA]`):

```bash
# Tier 1: Offline Root CA (pathlen:2)
peep gen ca "Example Corp Root CA" -O "Example Corp" --pathlen 2 -o root-ca.pem

# Tier 2: Policy Intermediate CA (pathlen:1)
peep gen ca "Example Corp Policy CA" \
  --ca root-ca.pem --ca-key root-ca.key \
  -O "Example Corp" --pathlen 1 -o policy-ca.pem --chain-out policy-ca-chain.pem

# Tier 3: Name-Constrained Issuing Intermediate CA (pathlen:0)
peep gen ca "Example Corp Issuing CA" \
  --ca policy-ca.pem --ca-key policy-ca.key \
  -O "Example Corp" --pathlen 0 --permitted-domain .corp.example.com \
  -o issuing-ca.pem --chain-out issuing-ca-chain.pem

# Leaf signed by Tier 3 with --ca-chain policy-ca.pem -> 3-cert wire-order fullchain
peep gen sign api.corp.example.com \
  --ca issuing-ca.pem --ca-key issuing-ca.key --ca-chain policy-ca.pem --days 90
```

**Terminal response (Tier 3 Leaf Signing):**

```text
  CERTIFICATE SIGNED

    [PASS] Leaf Cert   -> api.corp.example.com.pem (mode 0644)
    [PASS] Fullchain   -> api.corp.example.com-fullchain.pem (3 cert(s), wire order, root excluded)
    [PASS] Private Key -> api.corp.example.com.key (mode 0600)

  Subject:           CN=api.corp.example.com
  Issuer:            CN=Example Corp Issuing CA,O=Example Corp
  Profile:           server
  DNS SANs:          api.corp.example.com
  Serial:            A684010DE87D2C3B01B38293840EBF96
  Valid Until:       2027-03-24 06:30 UTC (89 days)
  SHA-256:           3879:6D20:DB6A:6B55:7F9E:4CB4:CF82:AF08:D6ED:3734:9F14:F415:697B:422E:98C3:878D
  Chain Order:       [PASS] Wire order verified (root excluded)
  CA Trust:          [PASS] Verified against signing CA
  Key Match:         [PASS] Private key (ECDSA (P-256) 256-bit) matches leaf certificate public key
```

#### Signing External CSRs vs. One-Step Leaf Minting

When an application team submits an external `.csr` file (keeping their private key on their own host), pass the CSR file positionally or with `--csr`. `peep gen sign` verifies the CSR's Proof-of-Possession signature, enforces `CA:FALSE`, and produces both the leaf cert and wire-order fullchain:

```bash
peep gen sign ./app.corp.example.com.csr \
  --ca intermediate-ca.pem --ca-key intermediate-ca.key --days 90
```

**Terminal response:**

```text
  CERTIFICATE SIGNED

    [PASS] Leaf Cert   -> app.corp.example.com.pem (mode 0644)
    [PASS] Fullchain   -> app.corp.example.com-fullchain.pem (2 cert(s), wire order, root excluded)

  Subject:           CN=app.corp.example.com,O=Example Corp
  Issuer:            CN=Example Corp Issuing CA,O=Example Corp
  Profile:           server
  DNS SANs:          app.corp.example.com
  Serial:            B99054556A56EAAEF0F17FD1CA008B3
  Valid Until:       2027-03-24 06:30 UTC (89 days)
  SHA-256:           BD13:36FD:66FA:308A:3D1F:1927:62F3:8251:1FED:D8BD:29EA:AD42:C07B:71DB:2FEF:7FC1
  Chain Order:       [PASS] Wire order verified (root excluded)
  CA Trust:          [PASS] Verified against signing CA
```

#### Verifying Signed Fullchains Offline

Audit any generated 2-tier or 3-tier fullchain against its private key and Root CA with `peep` before deploying to nginx, Envoy, or HAProxy:

```bash
peep ./api.corp.example.com-fullchain.pem \
  -k ./api.corp.example.com.key \
  --ca-bundle ./root-ca.pem \
  --internal-ca
```

**Terminal response (3-Tier Chain Audit):**

```text
  Peeping at local file ./api.corp.example.com-fullchain.pem
  Format: Local PEM File
  Zero packets sent, 100% of the ASN.1 judged locally on disk.

  Verdict: Main Character Energy
  This is so clean I'm suspicious. You sure this is production?

  No issues found.

  [PASS] Key Match: Private key (ECDSA (P-256) 256-bit) matches leaf certificate public key
    Pre-flight key check passed. Zero 'key values mismatch' drama ahead.
  CHAIN OF TRUST

  [PASS] Leaf api.corp.example.com
    Expires: 89 days (Mar 24, 2027)
    Covers: api.corp.example.com
    Key: ECDSA P-256
    Serial: A684010DE87D2C3B01B38293840EBF96
    SHA-256: 3879:6D20:DB6A:6B55:7F9E:4CB4:CF82:AF08:D6ED:3734:9F14:F415:697B:422E:98C3:878D

    |- [PASS] Issuing CA Example Corp Issuing CA
    |  Expires: 1824 days (Dec 23, 2031)
    |  Key: ECDSA P-256
    |  Serial: 14155FE1DD31F59D519978AE4BCC06F
    |  SHA-256: 0613:2F59:3798:E065:78C5:ACE3:2B9D:2169:326F:AEB1:B26A:835A:B8A7:A7EB:907C:8E13

      `- [PASS] Issuing CA Example Corp Policy CA
         Expires: 1824 days (Dec 23, 2031)
         Key: ECDSA P-256
         Serial: 90FB4D0064C22357A52A80FA63BD13E9
         SHA-256: D40F:19AB:0654:CF3B:6139:991E:5E6A:4B38:E821:EA8A:391D:F592:0BA1:4243:30B8:9AE8


  [PASS] Chain verified against custom CA bundle (./root-ca.pem) (Trusted Root: Example Corp Root CA)
         CA Store: ./root-ca.pem
         The chain is solid. Your OS agrees. Browsers agree. I reluctantly
         agree.

  Scan completed in 1ms
```

---

### 8. Opt-In OS Trust Store Management (`peep gen trust`)

`peep gen trust` installs or removes a local Root CA certificate from the host OS trust store.
- **Explicit opt-in only:** `peep gen ca` never touches your OS trust store automatically.
- **Leaf certificate refusal:** Passing an end-entity (`CA:FALSE`) certificate fails immediately with exit code `1`:
  ```text
  [FAIL] certificate "./api.corp.example.com.pem" (api.corp.example.com) is not a CA certificate (BasicConstraints CA:FALSE); refusing to trust an end-entity certificate as a root CA
  ```
- **Always preview first with `--dry-run`:** Prints the exact OS target path and system command without mutating system state.

#### Cross-Platform Trust Store Matrix

| Platform | Default Scope (System-Wide, Admin/Root) | `--user` Scope (No Root/Admin Required) |
|----------|------------------------------------------|------------------------------------------|
| **macOS (`darwin`)** | `/Library/Keychains/System.keychain` (`/usr/bin/security add-trusted-cert -d -r trustRoot`, or `trustAsRoot` for intermediate CAs) | `~/Library/Keychains/login.keychain-db` (`/usr/bin/security add-trusted-cert -r trustRoot`, or `trustAsRoot` for intermediate CAs) |
| **Linux (Debian/Ubuntu)** | `/usr/local/share/ca-certificates/peep-<slug>-<sha256-8>.crt` + `update-ca-certificates` (`--fresh` on uninstall) | Unsupported (system store only; `--user` returns an error) |
| **Linux (RHEL/Fedora/CentOS)** | `/etc/pki/ca-trust/source/anchors/peep-<slug>-<sha256-8>.pem` + `update-ca-trust extract` | Unsupported (system store only; `--user` returns an error) |
| **Linux (SUSE)** | `/etc/pki/trust/anchors/peep-<slug>-<sha256-8>.pem` + `update-ca-certificates` | Unsupported (system store only; `--user` returns an error) |
| **Linux (Arch)** | `/etc/ca-certificates/trust-source/anchors/peep-<slug>-<sha256-8>.crt` + `update-ca-trust` | Unsupported (system store only; `--user` returns an error) |
| **Windows** | `LocalMachine\Root` (`certutil -addstore -f Root` / `-delstore Root <SHA1>`) | `CurrentUser\Root` (`certutil -user -addstore -f Root` / `-user -delstore Root <SHA1>`) |
| **AIX & other Unix** | Manual guidance: `--ca-bundle <path>` or `SSL_CERT_FILE=<path>` / `SSL_CERT_DIR` | Same (`--ca-bundle` / `SSL_CERT_FILE`) |

#### Example: Preview Install & Uninstall (`--dry-run`)

```bash
# Preview system-wide install (macOS example)
peep gen trust install ./root-ca.pem --dry-run

# Install into user-scoped trust store (macOS login keychain / Windows CurrentUser\Root)
peep gen trust install ./root-ca.pem --user

# Remove when no longer needed
peep gen trust uninstall ./root-ca.pem --user
```

**Terminal response (`peep gen trust install ./root-ca.pem --dry-run`):**

```text
  TRUST STORE INSTALL (DRY RUN)

    [INFO] Dry run only -- system trust store was not modified

  OS:                darwin
  Store:             /Library/Keychains/System.keychain
  Subject:           CN=Example Corp Root CA,O=Example Corp
  SHA-256:           A846:21D7:77D3:20B2:4AC4:8A1B:127E:0F17:03EC:266C:EB58:EBD9:CC14:C6BB:83FB:0F7B
  Command:           /usr/bin/security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain /etc/pki/root-ca.pem
  Admin Required:    true
  Notes:             Adds CA to the macOS System keychain (requires sudo/administrator privileges). Use --user to install in your login keychain instead.
```

**JSON response (`peep gen trust install ./root-ca.pem --user --dry-run --json`):**

```json
{
  "action": "gen-trust-install",
  "applied": false,
  "command": [
    "/usr/bin/security",
    "add-trusted-cert",
    "-r",
    "trustRoot",
    "-k",
    "~/Library/Keychains/login.keychain-db",
    "/etc/pki/root-ca.pem"
  ],
  "dry_run": true,
  "fingerprint_sha1": "0D7D04807208B4E6997999E6768C904BF0D144B3",
  "fingerprint_sha256": "A84621D777D320B24AC48A1B127E0F1703EC266CEB58EBD9CC14C6BB83FB0F7B",
  "needs_admin": false,
  "notes": "Adds CA to the current user's login keychain without root privileges; macOS may prompt for keychain authentication.",
  "os": "darwin",
  "store": "~/Library/Keychains/login.keychain-db",
  "subject": "CN=Example Corp Root CA,O=Example Corp",
  "user_store": true
}
```

---

### 9. Standalone Private Keys (`peep gen key`) — Advanced / Special-Case

Most workflows do not need a separate key generation step because `peep gen csr`, `peep gen self-signed`, `peep gen ca`, and `peep gen sign` generate a fresh `0600` private key automatically. Use `peep gen key` when you need a standalone key pair — for example, pre-generating a passphrase-encrypted CA key, pinning a reusable key across renewals, or piping a key directly to stdout.

#### Supported Algorithms (`--alg`)

| `--alg` Value | Cryptographic Key | Bits | Notes |
|---------------|-------------------|------|-------|
| `ecdsa-p256` _(default)_ | ECDSA NIST P-256 | 256 | Fast, compact, universal TLS support |
| `ecdsa-p384` | ECDSA NIST P-384 | 384 | Higher security margin for CAs & regulated workloads |
| `ecdsa-p521` | ECDSA NIST P-521 | 521 | Maximum NIST prime-curve strength |
| `ed25519` | Ed25519 (RFC 8410) | 256 | Always encoded as PKCS#8 |
| `rsa-2048` | RSA 2048-bit | 2048 | Baseline RSA compatibility |
| `rsa-3072` | RSA 3072-bit | 3072 | Recommended RSA strength (128-bit equivalent) |
| `rsa-4096` | RSA 4096-bit | 4096 | Long-lived RSA root/issuing CAs |

#### Key Format & Encryption Flags

- `--key-format pkcs8|legacy`: Unencrypted PEM output format. `pkcs8` (default) writes `BEGIN PRIVATE KEY`; `legacy` writes `BEGIN RSA PRIVATE KEY` (PKCS#1) or `BEGIN EC PRIVATE KEY` (SEC1). Ed25519 always uses `pkcs8`.
- `--encrypt`: Encrypts the key as PKCS#8 `BEGIN ENCRYPTED PRIVATE KEY` using PBES2 (`PBKDF2-HMAC-SHA256` @ 600,000 iterations + `AES-256-CBC`).
- Passphrase sources (mutually exclusive):
  - `--passphrase-env <VAR>` — read from environment variable (CI/automation-safe).
  - `--passphrase-file <path>` — read from file (64 KiB cap; trailing `\r\n` trimmed).
  - Interactive TTY prompt (with confirmation) when neither flag is supplied. In non-interactive mode without `--passphrase-env` or `--passphrase-file`, `peep` fails closed.
- `--pub-out <path>`: Also write the SubjectPublicKeyInfo (`BEGIN PUBLIC KEY`) PEM with mode `0644`.
- `--stdout`: Emit the private key PEM directly to stdout (cannot be combined with `--json`).

#### Example: Generate ECDSA P-256 Private + Public Key

```bash
peep gen key --alg ecdsa-p256 -o server.key --pub-out server.pub
```

**Terminal response:**

```text
  PRIVATE KEY GENERATED

    [PASS] Private Key -> server.key (mode 0600)
    [PASS] Public Key  -> server.pub (mode 0644)

  Algorithm:         ecdsa-p256
  Key Type:          ECDSA P-256 (256 bits)
  Format:            pkcs8
  Encrypted:         false
  SPKI SHA-256:      03DE:BD2E:963F:3A82:53E6:4644:4AE5:1490:79BE:02BD:C323:AFE9:A021:DC7D:00FE:CDD1
  SPKI Pin:          pin-sha256=A969LpY/OoJT5kZESuUUkHm+Ar3DI6/poCHcfQD+zdE=
```

#### Example: Generate Encrypted RSA-3072 Key with JSON Output

```bash
KEY_PASS="correct-horse-battery-staple" \
  peep gen key --alg rsa-3072 --encrypt --passphrase-env KEY_PASS -o ca.key --json
```

**JSON response (`--json`):**

```json
{
  "action": "gen-key",
  "key_path": "ca.key",
  "metadata": {
    "algorithm": "rsa-3072",
    "encrypted": true,
    "format": "pkcs8",
    "key_bits": 3072,
    "key_type": "RSA",
    "public_key_pin": "vc4IKuxGYgC8w2ztw5MIFnEeeD1ZN722RHeH6dl/7Hk=",
    "public_key_sha256": "BDCE082AEC466200BCC36CEDC3930816711E783D5937BDB6447787E9D97FEC79"
  }
}
```

#### Example: Pipe a Key to Stdout

```bash
peep gen key --alg ed25519 --stdout | head -n 1
# -----BEGIN PRIVATE KEY-----
```

---

## See Also

- [Enterprise & Cloud ACME Auto-Rotation Playbook (`peep acme`)](acme-automation.md)
- [ACME Config, Secret URI & Schema Reference](acme-config-reference.md)
- Online Guides: [peepcli.com/guides/](https://peepcli.com/guides/)
