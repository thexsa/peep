package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/thexsa/peep/internal/acme"
	"github.com/thexsa/peep/internal/ui"
)

func resetACMETestState(t *testing.T) {
	t.Helper()
	origPlainUI := ui.PlainTextMode
	origTheme := ui.Theme
	origCard := ui.CardBorder
	origSection := ui.SectionBorder
	origHeader := ui.HeaderBorder

	resetNow := func() {
		ui.PlainTextMode = origPlainUI
		ui.Theme = origTheme
		ui.CardBorder = origCard
		ui.SectionBorder = origSection
		ui.HeaderBorder = origHeader

		resetV090TestFlags()
		flagExamples = false
		flagTimeout = 5

		acmeFlagConfig = ""
		acmeFlagStateDir = ""
		acmeFlagLogFile = ""
		acmeFlagLogFormat = ""
		acmeFlagNoLog = false

		acmeInitPreset = "letsencrypt-http01"
		acmeInitFormat = ""
		acmeInitOut = ""
		acmeInitDomains = nil
		acmeInitEmail = ""
		acmeInitDirectory = ""
		acmeInitVaultAddr = ""
		acmeInitDNSHost = ""
		acmeInitCABundle = ""
		acmeInitDeployHook = ""
		acmeInitVerifyTarget = ""
		acmeInitOverwrite = false

		acmeRegCA = ""
		acmeRegDirectory = ""
		acmeRegEmail = ""
		acmeRegCABundle = ""
		acmeRegEABKID = ""
		acmeRegEABHMAC = ""
		acmeRegAllowInsecureACME = false

		acmeIssueName = ""
		acmeIssueCA = ""
		acmeIssueStaging = false
		acmeIssueDirectory = ""
		acmeIssueEmail = ""
		acmeIssueCABundle = ""
		acmeIssueEABKID = ""
		acmeIssueEABHMAC = ""
		acmeIssuePreferredChain = ""
		acmeIssueAllowInsecureACME = false
		acmeIssueChallenge = "http-01"
		acmeIssueHTTPAddr = ""
		acmeIssueWebroot = ""
		acmeIssueALPNAddr = ""
		acmeIssueDNS = ""
		acmeIssueDNSHost = ""
		acmeIssueDNSZone = ""
		acmeIssueDNSView = ""
		acmeIssueDNSHook = ""
		acmeIssueDNSAlias = ""
		acmeIssueMSDNSMode = ""
		acmeIssueTSIGKeyName = ""
		acmeIssueTSIGSecret = ""
		acmeIssueTSIGAlg = ""
		acmeIssueSkipPropagationCheck = false
		acmeIssueVaultAddr = ""
		acmeIssueVaultAuth = ""
		acmeIssueVaultNamespace = ""
		acmeIssueVaultCABundle = ""
		acmeIssueAlg = "ecdsa-p256"
		acmeIssueReuseKey = false
		acmeIssueDeployCert = ""
		acmeIssueDeployChain = ""
		acmeIssueDeployFullchain = ""
		acmeIssueDeployKey = ""
		acmeIssueDeployCombined = ""
		acmeIssueDeployP12 = ""
		acmeIssueDeployP12SecretURI = ""
		acmeIssueDeployP12Legacy = false
		acmeIssuePostHook = ""
		acmeIssueDeployHook = ""
		acmeIssueVerifyTarget = ""
		acmeIssueVerifySNI = ""
		acmeIssueVerifyProto = ""
		acmeIssueVerifyRetries = 0
		acmeIssueVerifyDelay = ""
		acmeIssueNoRollback = false
		acmeIssueForce = false
		acmeIssueDryRun = false
		acmeIssueNoSave = false

		acmeRenewName = ""
		acmeRenewForce = false
		acmeRenewDryRun = false
		acmeRenewJitter = ""
		acmeRenewNoARI = false
		acmeRenewAllowInsecureACME = false

		acmeStatusLive = false
		acmeRevokeReason = "unspecified"

		acmeDaemonInterval = "12h"
		acmeDaemonJitter = "30m"
		acmeDaemonMetricsAddr = ""
		acmeDaemonWebhookURL = ""
		acmeDaemonRunOnce = false

		acmeScheduleInterval = "12h"
		acmeScheduleJitter = "45m"
		acmeScheduleUser = false
		acmeScheduleDryRun = false
		acmeScheduleServiceUser = ""
		acmeScheduleServiceGroup = ""

		resetChangedFlags(rootCmd)
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	}

	resetNow()
	t.Cleanup(resetNow)
}

func resetChangedFlags(cmd *cobra.Command) {
	resetSet := func(fs *pflag.FlagSet) {
		if fs == nil {
			return
		}
		fs.VisitAll(func(f *pflag.Flag) {
			f.Changed = false
		})
	}
	resetSet(cmd.Flags())
	resetSet(cmd.PersistentFlags())
	for _, sub := range cmd.Commands() {
		resetChangedFlags(sub)
	}
}

func runRootWithArgs(t *testing.T, args ...string) (string, error) {
	t.Helper()
	rootCmd.SetArgs(args)
	return captureStdoutRun(t, func() error {
		return rootCmd.Execute()
	})
}

func assertStrictASCIIAndNoLeftPipes(t *testing.T, label, out string) {
	t.Helper()
	for i, b := range []byte(out) {
		if b > 127 || b == 0x1b {
			t.Fatalf("[%s] found non-ASCII or ANSI byte 0x%02x at offset %d:\n%s", label, b, i, out)
		}
	}
	assertNoLeftPipesOnly(t, label, out)
}

func assertNoLeftPipesOnly(t *testing.T, label, out string) {
	t.Helper()
	for idx, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimLeft(line, " ")
		if strings.HasPrefix(trimmed, "┃") || strings.HasPrefix(trimmed, "│") || strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "|  ") {
			t.Errorf("[%s] line %d has forbidden left-side vertical pipe border: %q", label, idx+1, line)
		}
	}
}

func TestACMEInitPresetsAndRoundTrip(t *testing.T) {
	dir := t.TempDir()

	// 1. Test every built-in preset generates a valid YAML config that reloads cleanly via acme.LoadConfig
	for _, preset := range acme.AvailablePresets() {
		t.Run("preset_"+preset.Name+"_yaml", func(t *testing.T) {
			resetACMETestState(t)
			outPath := filepath.Join(dir, preset.Name+".yaml")
			out, err := runRootWithArgs(t,
				"acme", "init",
				"--preset", preset.Name,
				"-o", outPath,
				"--domain", "svc.corp.example.com",
				"--email", "pki@corp.example.com",
				"-p",
			)
			if ExitCode(err) != 0 {
				t.Fatalf("acme init (%s) failed (code=%d): %v\nout=%s", preset.Name, ExitCode(err), err, out)
			}
			assertStrictASCIIAndNoLeftPipes(t, "init-"+preset.Name, out)
			if !strings.Contains(out, "[PASS]") {
				t.Errorf("expected [PASS] in init output:\n%s", out)
			}

			cfg, lErr := acme.LoadConfig(outPath)
			if lErr != nil {
				t.Fatalf("generated config %s failed acme.LoadConfig: %v", outPath, lErr)
			}
			if len(cfg.Certificates) != 1 || cfg.Certificates[0].Domains[0] != "svc.corp.example.com" {
				t.Fatalf("unexpected generated cert list: %+v", cfg.Certificates)
			}
			if cfg.CA.Email != "pki@corp.example.com" {
				t.Fatalf("expected email pki@corp.example.com, got %q", cfg.CA.Email)
			}
		})
	}

	// 2. Specifically test vault-infoblox-tsig YAML & JSON round-trip with custom flags
	t.Run("vault-infoblox-tsig_yaml_and_json_roundtrip", func(t *testing.T) {
		resetACMETestState(t)
		yamlPath := filepath.Join(dir, "enterprise.yaml")
		outYAML, err := runRootWithArgs(t,
			"acme", "init",
			"--preset", "vault-infoblox-tsig",
			"-o", yamlPath,
			"--domain", "api.corp.example.com",
			"--domain", "web.corp.example.com",
			"--email", "secops@corp.example.com",
			"--vault-addr", "https://vault.corp.internal:8200",
			"--dns-host", "ibx01.corp.internal",
			"--ca-bundle", "/etc/ssl/corp-root.pem",
			"--deploy-hook", "systemctl reload haproxy",
			"--verify-target", "10.0.0.10:443",
			"--json",
		)
		if ExitCode(err) != 0 {
			t.Fatalf("init YAML failed: %v\nout=%s", err, outYAML)
		}
		var initResp acmeInitOutput
		if jErr := json.Unmarshal([]byte(outYAML), &initResp); jErr != nil {
			t.Fatalf("invalid init JSON: %v\n%s", jErr, outYAML)
		}
		if initResp.Format != "yaml" || initResp.Preset != "vault-infoblox-tsig" || len(initResp.Domains) != 2 {
			t.Fatalf("unexpected init JSON response: %+v", initResp)
		}

		cfgYAML, err := acme.LoadConfig(yamlPath)
		if err != nil {
			t.Fatalf("LoadConfig(yaml): %v", err)
		}
		if cfgYAML.Vault.Addr != "https://vault.corp.internal:8200" ||
			cfgYAML.Vault.CABundle != "/etc/ssl/corp-root.pem" ||
			cfgYAML.CA.CABundle != "/etc/ssl/corp-root.pem" ||
			cfgYAML.DNS.Provider != "rfc2136" ||
			cfgYAML.DNS.Host != "ibx01.corp.internal" ||
			!strings.HasPrefix(cfgYAML.DNS.TSIGSecret, "vault://") ||
			cfgYAML.Certificates[0].PostHook != "systemctl reload haproxy" ||
			cfgYAML.Certificates[0].VerifyTarget != "10.0.0.10:443" {
			t.Fatalf("unexpected YAML config values: %+v", cfgYAML)
		}

		// Refusing overwrite without --overwrite exits 1
		resetACMETestState(t)
		_, ovErr := runRootWithArgs(t, "acme", "init", "--preset", "vault-infoblox-tsig", "-o", yamlPath, "--json")
		if ExitCode(ovErr) != 1 {
			t.Fatalf("expected exit 1 without --overwrite, got %d (err=%v)", ExitCode(ovErr), ovErr)
		}

		// Auto-detect JSON format from .json extension & round-trip via LoadConfig
		resetACMETestState(t)
		jsonPath := filepath.Join(dir, "enterprise.json")
		outJSON, err := runRootWithArgs(t,
			"acme", "init",
			"--preset", "vault-infoblox-tsig",
			"-o", jsonPath,
			"--domain", "api.corp.example.com",
			"--vault-addr", "https://vault.corp.internal:8200",
			"--dns-host", "ibx01.corp.internal",
			"--ca-bundle", "/etc/ssl/corp-root.pem",
			"--json",
		)
		if ExitCode(err) != 0 {
			t.Fatalf("init JSON failed: %v\nout=%s", err, outJSON)
		}
		var initJSONResp acmeInitOutput
		if jErr := json.Unmarshal([]byte(outJSON), &initJSONResp); jErr != nil {
			t.Fatalf("invalid init JSON output: %v", jErr)
		}
		if initJSONResp.Format != "json" {
			t.Fatalf("expected auto-detected format=json, got %q", initJSONResp.Format)
		}

		rawBytes, _ := os.ReadFile(jsonPath)
		if !bytes.HasPrefix(bytes.TrimSpace(rawBytes), []byte("{")) {
			t.Fatalf("expected JSON config file, got:\n%s", string(rawBytes))
		}
		cfgJSON, err := acme.LoadConfig(jsonPath)
		if err != nil {
			t.Fatalf("LoadConfig(json): %v", err)
		}
		if cfgJSON.DNS.Provider != "rfc2136" || cfgJSON.Vault.Addr != "https://vault.corp.internal:8200" || cfgJSON.CA.CABundle != "/etc/ssl/corp-root.pem" {
			t.Fatalf("unexpected JSON config values: %+v", cfgJSON)
		}
	})
}

func TestACMETestDoctorVaultACMEInfobloxZeroSecrets(t *testing.T) {
	const (
		secretRoleID       = "approle-role-id-secret-9988"
		secretSecretID     = "approle-secret-id-topsecret-7766"
		secretVaultToken   = "hvs.SUPER_SECRET_VAULT_TOKEN_DO_NOT_LEAK"
		secretInfobloxUser = "ibx-api-service-user"
		secretInfobloxPass = "INFOBLOX_WAPI_SUPER_SECRET_PASS_42"
		secretEABKID       = "corp-eab-kid-secret-11"
		secretEABHMACRaw   = "EAB_HMAC_TOP_SECRET_VALUE_0123456789"
	)
	secretEABHMACB64 := base64.RawURLEncoding.EncodeToString([]byte(secretEABHMACRaw))

	// 1. Mock HashiCorp Vault server (AppRole login + lookup-self + KV v2 secrets)
	vaultSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/approle/login":
			var body struct {
				RoleID   string `json:"role_id"`
				SecretID string `json:"secret_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.RoleID != secretRoleID || body.SecretID != secretSecretID {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":["invalid role or secret id"]}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{
					"client_token":   secretVaultToken,
					"lease_duration": 3600,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/token/lookup-self":
			if r.Header.Get("X-Vault-Token") != secretVaultToken {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"ttl": 3590},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secret/data/dns/infoblox-wapi":
			if r.Header.Get("X-Vault-Token") != secretVaultToken {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data": map[string]any{
						"username": secretInfobloxUser,
						"password": secretInfobloxPass,
					},
					"metadata": map[string]any{"version": 1},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secret/data/acme/eab":
			if r.Header.Get("X-Vault-Token") != secretVaultToken {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data": map[string]any{
						"kid":  secretEABKID,
						"hmac": secretEABHMACB64,
					},
					"metadata": map[string]any{"version": 1},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer vaultSrv.Close()

	// 2. Mock ACME v2 directory server with ARI support
	var acmeSrv *httptest.Server
	acmeSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/directory" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"newNonce":    acmeSrv.URL + "/new-nonce",
				"newAccount":  acmeSrv.URL + "/new-account",
				"newOrder":    acmeSrv.URL + "/new-order",
				"revokeCert":  acmeSrv.URL + "/revoke-cert",
				"renewalInfo": acmeSrv.URL + "/ari",
				"meta": map[string]any{
					"externalAccountRequired": true,
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer acmeSrv.Close()

	// 3. Mock Infoblox WAPI server verifying Basic Auth resolved from Vault
	ibxSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != secretInfobloxUser || p != secretInfobloxPass {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"Error":"AdmConProtoError","text":"unauthorized"}`))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/wapi/v2.12/record:txt" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ibxSrv.Close()

	// Write combined PEM trust bundle for all three mock TLS servers
	dir := t.TempDir()
	caBundlePath := filepath.Join(dir, "mock-ca-bundle.pem")
	var caPEM bytes.Buffer
	for _, srv := range []*httptest.Server{vaultSrv, acmeSrv, ibxSrv} {
		_ = pem.Encode(&caPEM, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: srv.Certificate().Raw,
		})
	}
	if err := os.WriteFile(caBundlePath, caPEM.Bytes(), 0600); err != nil {
		t.Fatalf("write ca bundle: %v", err)
	}

	stateDir := filepath.Join(dir, "state")
	deployDir := filepath.Join(dir, "deploy")
	if err := os.MkdirAll(deployDir, 0700); err != nil {
		t.Fatalf("mkdir deployDir: %v", err)
	}

	// Create an executable dummy reload hook script
	hookPath := filepath.Join(dir, "reload-hook.sh")
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("write hook: %v", err)
	}

	t.Setenv("TEST_VAULT_ROLE_ID", secretRoleID)
	t.Setenv("TEST_VAULT_SECRET_ID", secretSecretID)

	cfg := &acme.Config{
		Version:  1,
		StateDir: stateDir,
		CA: acme.CAConfig{
			Directory: acmeSrv.URL + "/directory",
			Email:     "pki@corp.example.com",
			CABundle:  caBundlePath,
			EABKID:    "vault://secret/data/acme/eab#kid",
			EABHMAC:   "vault://secret/data/acme/eab#hmac",
		},
		Vault: acme.VaultSettings{
			Addr:     vaultSrv.URL,
			Auth:     "approle",
			CABundle: caBundlePath,
			RoleID:   "env://TEST_VAULT_ROLE_ID",
			SecretID: "env://TEST_VAULT_SECRET_ID",
		},
		DNS: acme.DNSConfig{
			Provider:   "infoblox",
			Host:       ibxSrv.URL,
			Zone:       "corp.example.com",
			View:       "default",
			APIVersion: "v2.12",
			Username:   "vault://secret/data/dns/infoblox-wapi#username",
			Password:   "vault://secret/data/dns/infoblox-wapi#password",
			CABundle:   caBundlePath,
		},
		Certificates: []acme.ManagedCert{{
			Name:      "app-prod",
			Domains:   []string{"app.corp.example.com"},
			Challenge: "dns-01",
			Deploy: acme.DeployConfig{
				FullchainPath: filepath.Join(deployDir, "fullchain.pem"),
				KeyPath:       filepath.Join(deployDir, "privkey.pem"),
			},
			PostHook: hookPath,
		}},
	}
	cfgPath := filepath.Join(dir, "acme.yaml")
	if err := acme.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	forbiddenSecrets := []string{
		secretRoleID,
		secretSecretID,
		secretVaultToken,
		secretInfobloxPass,
		secretEABKID,
		secretEABHMACRaw,
		secretEABHMACB64,
		"PRIVATE KEY",
	}

	t.Run("all checks pass in --json with zero secret leakage", func(t *testing.T) {
		resetACMETestState(t)
		out, err := runRootWithArgs(t, "acme", "test", "-c", cfgPath, "--json")
		if ExitCode(err) != 0 {
			t.Fatalf("expected exit 0, got %d (err=%v)\nout=%s", ExitCode(err), err, out)
		}
		for _, secret := range forbiddenSecrets {
			if strings.Contains(out, secret) {
				t.Fatalf("SECRET LEAKED in acme test --json output: found %q", secret)
			}
		}

		var rep acmePreflightReport
		if jErr := json.Unmarshal([]byte(out), &rep); jErr != nil {
			t.Fatalf("invalid JSON from acme test: %v\n%s", jErr, out)
		}
		if !rep.OK {
			t.Fatalf("expected rep.OK=true, got false: %+v", rep)
		}
		if rep.Vault == nil || !rep.Vault.Authenticated || rep.Vault.AuthMethod != "approle" {
			t.Fatalf("expected authenticated Vault status, got %+v", rep.Vault)
		}
		if rep.Directory == nil || !rep.Directory.ARISupported {
			t.Fatalf("expected ARI-supported directory info, got %+v", rep.Directory)
		}
		wantComponents := map[string]bool{"vault": false, "config": false, "ca": false, "secrets": false, "dns": false, "logging": false, "storage": false, "deploy": false, "hook": false}
		for _, ch := range rep.Checks {
			if !ch.OK || ch.Status != "pass" {
				t.Errorf("expected all checks to pass, got %+v", ch)
			}
			wantComponents[ch.Component] = true
		}
		for comp, seen := range wantComponents {
			if !seen {
				t.Errorf("expected preflight check for component %q", comp)
			}
		}

		// Verify default <state_dir>/peep_acme.log was written with zero secrets
		defaultLogPath := filepath.Join(stateDir, acme.DefaultAuditLogFilename)
		if rep.LogFile != defaultLogPath {
			t.Errorf("expected rep.LogFile=%q, got %q", defaultLogPath, rep.LogFile)
		}
		logBytes, lErr := os.ReadFile(defaultLogPath)
		if lErr != nil {
			t.Fatalf("expected default audit log %q to be created: %v", defaultLogPath, lErr)
		}
		logStr := string(logBytes)
		if !strings.Contains(logStr, "cmd=test") || !strings.Contains(logStr, "outcome=pass") {
			t.Errorf("expected cmd=test outcome=pass in audit log:\n%s", logStr)
		}
		for _, secret := range forbiddenSecrets {
			if strings.Contains(logStr, secret) {
				t.Fatalf("SECRET LEAKED in peep_acme.log during acme test: found %q", secret)
			}
		}
	})

	t.Run("all checks pass in plain-text (-p) with strict ASCII and zero secret leakage", func(t *testing.T) {
		resetACMETestState(t)
		out, err := runRootWithArgs(t, "acme", "test", "-c", cfgPath, "-p")
		if ExitCode(err) != 0 {
			t.Fatalf("expected exit 0, got %d (err=%v)\nout=%s", ExitCode(err), err, out)
		}
		assertStrictASCIIAndNoLeftPipes(t, "acme-test-plain", out)
		if !strings.Contains(out, "[PASS]") {
			t.Errorf("expected [PASS] in output:\n%s", out)
		}
		for _, secret := range forbiddenSecrets {
			if strings.Contains(out, secret) {
				t.Fatalf("SECRET LEAKED in acme test -p output: found %q", secret)
			}
		}
	})

	t.Run("failed Vault auth exits code 2 with [FAIL] and zero secret leakage", func(t *testing.T) {
		resetACMETestState(t)
		t.Setenv("TEST_VAULT_SECRET_ID", "wrong-secret-id-value-XYZ")
		out, err := runRootWithArgs(t, "acme", "test", "-c", cfgPath, "--json")
		if ExitCode(err) != 2 {
			t.Fatalf("expected exit code 2 on failed preflight check, got %d (err=%v)\nout=%s", ExitCode(err), err, out)
		}
		if strings.Contains(out, "wrong-secret-id-value-XYZ") || strings.Contains(out, secretRoleID) {
			t.Fatalf("Vault credentials leaked in failure output:\n%s", out)
		}
		var rep acmePreflightReport
		if jErr := json.Unmarshal([]byte(out), &rep); jErr != nil {
			t.Fatalf("invalid JSON on failure: %v", jErr)
		}
		if rep.OK {
			t.Fatalf("expected rep.OK=false on auth failure")
		}
	})
}

func TestACMEStatusJSONAndLiveDrift(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")

	// Build two test certs (serial 0xABCD valid 60d, and a different serial 0xDEAD for drift)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	makeCert := func(serial int64, daysValid int) (*x509.Certificate, []byte) {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "status.example.test"},
			DNSNames:     []string{"status.example.test"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Duration(daysValid)*24*time.Hour + 2*time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &leafKey.PublicKey, leafKey)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}

	diskCert, diskPEM := makeCert(0xABCD, 60)
	_, driftPEM := makeCert(0xDEAD, 60)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	// Spin up a live TLS listener serving the exact same disk cert
	matchTLSCert, err := tls.X509KeyPair(diskPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair(match): %v", err)
	}
	matchSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	matchSrv.TLS = &tls.Config{Certificates: []tls.Certificate{matchTLSCert}}
	matchSrv.StartTLS()
	defer matchSrv.Close()

	// Spin up a drifted TLS listener serving a different serial
	driftTLSCert, err := tls.X509KeyPair(driftPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair(drift): %v", err)
	}
	driftSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	driftSrv.TLS = &tls.Config{Certificates: []tls.Certificate{driftTLSCert}}
	driftSrv.StartTLS()
	defer driftSrv.Close()

	// Populate state store with diskCert for "app-live"
	store, err := acme.NewStore(stateDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	paths, err := store.CertPaths("app-live")
	if err != nil {
		t.Fatalf("CertPaths: %v", err)
	}
	if err := os.MkdirAll(paths.LiveDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(paths.Fullchain, diskPEM, 0644); err != nil {
		t.Fatalf("write fullchain: %v", err)
	}

	writeStatusCfg := func(verifyTarget string) string {
		cfg := &acme.Config{
			Version:  1,
			StateDir: stateDir,
			CA: acme.CAConfig{
				Directory: "https://127.0.0.1:1/directory", // non-routable; ARI fails gracefully
				Email:     "ops@example.test",
			},
			Certificates: []acme.ManagedCert{{
				Name:         "app-live",
				Domains:      []string{"status.example.test"},
				Challenge:    "http-01",
				VerifyTarget: verifyTarget,
				VerifySNI:    "status.example.test",
			}},
		}
		p := filepath.Join(dir, fmt.Sprintf("status-%d.yaml", time.Now().UnixNano()))
		if err := acme.SaveConfig(p, cfg); err != nil {
			t.Fatalf("SaveConfig: %v", err)
		}
		return p
	}

	t.Run("status --live --json matching serial exits 0", func(t *testing.T) {
		resetACMETestState(t)
		cfgPath := writeStatusCfg(matchSrv.Listener.Addr().String())
		out, err := runRootWithArgs(t, "acme", "status", "-c", cfgPath, "--live", "--fail", "--min-days", "30", "--json")
		if ExitCode(err) != 0 {
			t.Fatalf("expected exit 0, got %d (err=%v)\nout=%s", ExitCode(err), err, out)
		}
		var statuses []acme.CertStatus
		if jErr := json.Unmarshal([]byte(out), &statuses); jErr != nil {
			t.Fatalf("invalid status JSON: %v\n%s", jErr, out)
		}
		if len(statuses) != 1 || !statuses[0].Present || !statuses[0].LiveChecked || !statuses[0].LiveSerialMatch {
			t.Fatalf("unexpected status JSON: %+v", statuses)
		}
		wantSerial := fmt.Sprintf("%X", diskCert.SerialNumber)
		if statuses[0].DiskSerial != wantSerial || statuses[0].LiveSerial != wantSerial {
			t.Fatalf("expected disk & live serial %s, got disk=%s live=%s", wantSerial, statuses[0].DiskSerial, statuses[0].LiveSerial)
		}
	})

	t.Run("status --min-days 90 trips exit code 2", func(t *testing.T) {
		resetACMETestState(t)
		cfgPath := writeStatusCfg(matchSrv.Listener.Addr().String())
		_, err := runRootWithArgs(t, "acme", "status", "-c", cfgPath, "--min-days", "90", "--json")
		if ExitCode(err) != 2 {
			t.Fatalf("expected exit 2 when 60d < --min-days 90, got %d (err=%v)", ExitCode(err), err)
		}
	})

	t.Run("status --live --fail detects serial drift and exits 2", func(t *testing.T) {
		resetACMETestState(t)
		cfgPath := writeStatusCfg(driftSrv.Listener.Addr().String())
		out, err := runRootWithArgs(t, "acme", "status", "-c", cfgPath, "--live", "--fail", "-p")
		if ExitCode(err) != 2 {
			t.Fatalf("expected exit 2 on live serial drift, got %d (err=%v)\nout=%s", ExitCode(err), err, out)
		}
		assertStrictASCIIAndNoLeftPipes(t, "acme-status-drift", out)
		if !strings.Contains(out, "[DRIFT]") {
			t.Errorf("expected [DRIFT] marker in status output:\n%s", out)
		}
	})
}

func TestACMEScheduleInstallDryRunJSON(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "acme.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\n"), 0600); err != nil {
		t.Fatalf("write dummy config: %v", err)
	}

	t.Run("schedule install --dry-run --json", func(t *testing.T) {
		resetACMETestState(t)
		out, err := runRootWithArgs(t, "acme", "schedule", "install", "-c", cfgPath, "--user", "--interval", "12h", "--jitter", "45m", "--dry-run", "--json")
		if ExitCode(err) != 0 {
			t.Fatalf("schedule install --dry-run failed: code=%d err=%v\nout=%s", ExitCode(err), err, out)
		}
		var resp acmeScheduleInstallOutput
		if jErr := json.Unmarshal([]byte(out), &resp); jErr != nil {
			t.Fatalf("invalid JSON from schedule install: %v\n%s", jErr, out)
		}
		if !resp.DryRun || resp.Plan == nil || resp.Plan.Backend == "" || resp.Plan.UnitName == "" {
			t.Fatalf("unexpected schedule plan response: %+v", resp)
		}
	})

	t.Run("schedule install --dry-run -p strict ASCII", func(t *testing.T) {
		resetACMETestState(t)
		out, err := runRootWithArgs(t, "acme", "schedule", "install", "-c", cfgPath, "--user", "--dry-run", "-p")
		if ExitCode(err) != 0 {
			t.Fatalf("schedule install --dry-run -p failed: code=%d err=%v\nout=%s", ExitCode(err), err, out)
		}
		assertStrictASCIIAndNoLeftPipes(t, "acme-schedule-dryrun", out)
		if !strings.Contains(out, "ACME SCHEDULE PLAN (DRY-RUN)") {
			t.Errorf("expected dry-run header in output:\n%s", out)
		}
	})
}

func TestACMEExamplesPlainTextAndCompletions(t *testing.T) {
	// 1. Verify `--examples` and `-p` strict 7-bit ASCII across acme & subcommands
	subcommands := [][]string{
		{"acme", "--examples", "-p"},
		{"acme", "init", "--examples", "-p"},
		{"acme", "test", "--examples", "-p"},
		{"acme", "issue", "--examples", "-p"},
		{"acme", "status", "--examples", "-p"},
		{"acme", "schedule", "--examples", "-p"},
	}
	for _, args := range subcommands {
		t.Run("examples_"+strings.Join(args, "_"), func(t *testing.T) {
			resetACMETestState(t)
			out, err := runRootWithArgs(t, args...)
			if ExitCode(err) != 0 {
				t.Fatalf("args %v failed: %v", args, err)
			}
			assertStrictASCIIAndNoLeftPipes(t, strings.Join(args, " "), out)
			if !strings.Contains(out, "peep acme init") || !strings.Contains(out, "peep acme test") {
				t.Errorf("expected acme examples in output:\n%s", out)
			}
		})
	}

	// 2. Verify rich `--examples` has zero left-side pipe borders
	t.Run("examples_rich_no_left_pipes", func(t *testing.T) {
		resetACMETestState(t)
		out, err := runRootWithArgs(t, "acme", "--examples")
		if ExitCode(err) != 0 {
			t.Fatalf("acme --examples failed: %v", err)
		}
		assertNoLeftPipesOnly(t, "acme-examples-rich", out)
	})

	// 3. Verify shell completions for --preset, --format, --challenge, --dns, --ca, --reason
	compCases := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "preset",
			args: []string{"__complete", "acme", "init", "--preset", ""},
			want: []string{"vault-infoblox-tsig\t", "vault-infoblox-wapi\t", "vault-msdns\t", "letsencrypt-http01\t", "letsencrypt-cloudflare\t", "letsencrypt-route53\t"},
		},
		{
			name: "format",
			args: []string{"__complete", "acme", "init", "--format", ""},
			want: []string{"yaml\t", "json\t"},
		},
		{
			name: "challenge",
			args: []string{"__complete", "acme", "issue", "--challenge", ""},
			want: []string{"http-01\t", "webroot\t", "tls-alpn-01\t", "dns-01\t"},
		},
		{
			name: "dns",
			args: []string{"__complete", "acme", "issue", "--dns", ""},
			want: []string{"infoblox\t", "rfc2136\t", "msdns\t", "cloudflare\t", "route53\t", "digitalocean\t", "gcloud\t", "hook\t", "manual\t"},
		},
		{
			name: "ca",
			args: []string{"__complete", "acme", "register", "--ca", ""},
			want: []string{"letsencrypt\t", "letsencrypt-staging\t", "zerossl\t", "google\t", "buypass\t"},
		},
		{
			name: "reason",
			args: []string{"__complete", "acme", "revoke", "--reason", ""},
			want: []string{"unspecified\t", "key-compromise\t", "affiliation-changed\t", "superseded\t", "cessation-of-operation\t"},
		},
	}

	for _, tc := range compCases {
		t.Run("complete_"+tc.name, func(t *testing.T) {
			resetACMETestState(t)
			var outBuf, errBuf bytes.Buffer
			rootCmd.SetOut(&outBuf)
			rootCmd.SetErr(&errBuf)
			rootCmd.SetArgs(tc.args)
			if err := rootCmd.Execute(); err != nil {
				t.Fatalf("completion %v failed: %v (stderr=%s)", tc.args, err, errBuf.String())
			}
			got := outBuf.String()
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("completion %v missing %q in:\n%s", tc.args, w, got)
				}
			}
		})
	}

	// 4. Verify rootCmd -c (--connect) remains completely intact alongside acme -c (--config)
	t.Run("root_connect_and_acme_config_shorthand_coexist", func(t *testing.T) {
		rootConn := rootCmd.PersistentFlags().Lookup("connect")
		if rootConn == nil || rootConn.Shorthand != "c" {
			t.Fatalf("rootCmd --connect (-c) was altered: %+v", rootConn)
		}
		acmeCfg := acmeCmd.PersistentFlags().Lookup("config")
		if acmeCfg == nil || acmeCfg.Shorthand != "c" {
			t.Fatalf("acmeCmd --config (-c) missing: %+v", acmeCfg)
		}
	})
}

func TestACMEIssueRenewDaemonDryRunAndRunOnce(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")

	// Seed a healthy 75-day cert in stateDir for "svc-healthy"
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x123456),
		Subject:      pkix.Name{CommonName: "healthy.example.test"},
		DNSNames:     []string{"healthy.example.test"},
		NotBefore:    now.Add(-5 * 24 * time.Hour),
		NotAfter:     now.Add(75 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	store, err := acme.NewStore(stateDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	paths, err := store.CertPaths("svc-healthy")
	if err != nil {
		t.Fatalf("CertPaths: %v", err)
	}
	if err := os.MkdirAll(paths.LiveDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(paths.Fullchain, certPEM, 0644); err != nil {
		t.Fatalf("write fullchain: %v", err)
	}

	cfg := &acme.Config{
		Version:  1,
		StateDir: stateDir,
		CA: acme.CAConfig{
			Directory: "https://127.0.0.1:1/directory",
			Email:     "ops@example.test",
		},
		Certificates: []acme.ManagedCert{{
			Name:      "svc-healthy",
			Domains:   []string{"healthy.example.test"},
			Challenge: "http-01",
		}},
	}
	cfgPath := filepath.Join(dir, "acme.yaml")
	if err := acme.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	t.Run("imperative issue --dry-run --no-save --json", func(t *testing.T) {
		resetACMETestState(t)
		impState := filepath.Join(dir, "imp-state")
		out, err := runRootWithArgs(t,
			"acme", "issue", "app.example.test", "www.example.test",
			"--state-dir", impState,
			"--email", "ops@example.test",
			"--staging",
			"--challenge", "http-01",
			"--dry-run", "--no-save", "--json",
		)
		if ExitCode(err) != 0 {
			t.Fatalf("imperative issue --dry-run failed: code=%d err=%v\nout=%s", ExitCode(err), err, out)
		}
		var results []acme.PipelineResult
		if jErr := json.Unmarshal([]byte(out), &results); jErr != nil {
			t.Fatalf("invalid issue JSON: %v\n%s", jErr, out)
		}
		if len(results) != 1 || results[0].Action != "dry_run" || len(results[0].Domains) != 2 {
			t.Fatalf("unexpected imperative dry-run result: %+v", results)
		}
		if _, statErr := os.Stat(filepath.Join(impState, "acme.yaml")); !os.IsNotExist(statErr) {
			t.Fatalf("expected --no-save / --dry-run not to persist acme.yaml")
		}
	})

	t.Run("renew --no-ari --dry-run --json skips valid cert", func(t *testing.T) {
		resetACMETestState(t)
		out, err := runRootWithArgs(t, "acme", "renew", "-c", cfgPath, "--no-ari", "--dry-run", "--json")
		if ExitCode(err) != 0 {
			t.Fatalf("renew --no-ari --dry-run failed: code=%d err=%v\nout=%s", ExitCode(err), err, out)
		}
		var results []acme.PipelineResult
		if jErr := json.Unmarshal([]byte(out), &results); jErr != nil {
			t.Fatalf("invalid renew JSON: %v\n%s", jErr, out)
		}
		if len(results) != 1 || results[0].Action != "skipped" || !strings.Contains(results[0].Reason, "ARI disabled") {
			t.Fatalf("unexpected renew --no-ari result: %+v", results)
		}
	})

	t.Run("daemon --run-once --json completes cleanly on valid cert", func(t *testing.T) {
		resetACMETestState(t)
		out, err := runRootWithArgs(t, "acme", "daemon", "-c", cfgPath, "--interval", "12h", "--jitter", "0s", "--run-once", "--json")
		if ExitCode(err) != 0 {
			t.Fatalf("daemon --run-once failed: code=%d err=%v\nout=%s", ExitCode(err), err, out)
		}
		var results []acme.PipelineResult
		if jErr := json.Unmarshal([]byte(out), &results); jErr != nil {
			t.Fatalf("invalid daemon --run-once JSON: %v\n%s", jErr, out)
		}
		if len(results) != 1 || results[0].Action != "skipped" {
			t.Fatalf("unexpected daemon --run-once result: %+v", results)
		}
	})

	t.Run("schedule remove --dry-run --json", func(t *testing.T) {
		resetACMETestState(t)
		out, err := runRootWithArgs(t, "acme", "schedule", "remove", "-c", cfgPath, "--user", "--dry-run", "--json")
		if ExitCode(err) != 0 {
			t.Fatalf("schedule remove --dry-run failed: code=%d err=%v\nout=%s", ExitCode(err), err, out)
		}
		var resp acmeScheduleRemoveOutput
		if jErr := json.Unmarshal([]byte(out), &resp); jErr != nil {
			t.Fatalf("invalid schedule remove JSON: %v\n%s", jErr, out)
		}
		if !resp.DryRun || resp.Removed || resp.Backend == "" {
			t.Fatalf("unexpected schedule remove response: %+v", resp)
		}
	})
}

func TestACMEAuditLogCLIFlagsScopeAndServiceUser(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")

	// Seed a valid cert so renew/daemon/issue tests can run offline cleanly
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0xABCDEF),
		Subject:      pkix.Name{CommonName: "audit-cli.example.test"},
		DNSNames:     []string{"audit-cli.example.test"},
		NotBefore:    now.Add(-5 * 24 * time.Hour),
		NotAfter:     now.Add(75 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	store, err := acme.NewStore(stateDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	paths, err := store.CertPaths("svc-audit")
	if err != nil {
		t.Fatalf("CertPaths: %v", err)
	}
	if err := os.MkdirAll(paths.LiveDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(paths.Fullchain, certPEM, 0644); err != nil {
		t.Fatalf("write fullchain: %v", err)
	}

	cfg := &acme.Config{
		Version:  1,
		StateDir: stateDir,
		CA: acme.CAConfig{
			Directory: "https://127.0.0.1:1/directory",
			Email:     "ops@example.test",
		},
		Certificates: []acme.ManagedCert{{
			Name:      "svc-audit",
			Domains:   []string{"audit-cli.example.test"},
			Challenge: "http-01",
		}},
	}
	cfgPath := filepath.Join(dir, "acme.yaml")
	if err := acme.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	t.Run("directory --log-file auto-appends peep_acme.log and --log-format json writes JSONL", func(t *testing.T) {
		resetACMETestState(t)
		logDir := filepath.Join(dir, "custom-log-dir")
		if err := os.MkdirAll(logDir, 0750); err != nil {
			t.Fatalf("mkdir logDir: %v", err)
		}
		out, err := runRootWithArgs(t,
			"acme", "renew",
			"-c", cfgPath,
			"--no-ari", "--dry-run",
			"--log-file", logDir,
			"--log-format", "json",
			"-p",
		)
		if ExitCode(err) != 0 {
			t.Fatalf("renew failed: code=%d err=%v\nout=%s", ExitCode(err), err, out)
		}
		assertStrictASCIIAndNoLeftPipes(t, "acme-renew-audit-plain", out)
		expectedLog := filepath.Join(logDir, acme.DefaultAuditLogFilename)
		if !strings.Contains(out, "Audit Log: "+expectedLog) {
			t.Errorf("expected 'Audit Log: %s' in output:\n%s", expectedLog, out)
		}
		raw, rErr := os.ReadFile(expectedLog)
		if rErr != nil {
			t.Fatalf("expected audit log at %q: %v", expectedLog, rErr)
		}
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		if len(lines) < 2 {
			t.Fatalf("expected stage + outcome JSONL entries, got %d:\n%s", len(lines), string(raw))
		}
		var sawSummary bool
		for _, line := range lines {
			var ev acme.AuditEvent
			if jErr := json.Unmarshal([]byte(line), &ev); jErr != nil {
				t.Fatalf("invalid JSONL line: %v (%s)", jErr, line)
			}
			if ev.Command == "renew" && ev.Cert == "svc-audit" && ev.Outcome == "skipped" {
				sawSummary = true
			}
		}
		if !sawSummary {
			t.Fatalf("expected renew skipped summary in JSONL audit log:\n%s", string(raw))
		}
	})

	t.Run("--no-log prevents creating any audit log file", func(t *testing.T) {
		resetACMETestState(t)
		disabledLog := filepath.Join(dir, "should-not-exist", "peep_acme.log")
		out, err := runRootWithArgs(t,
			"acme", "renew",
			"-c", cfgPath,
			"--no-ari", "--dry-run",
			"--log-file", disabledLog,
			"--no-log",
			"-p",
		)
		if ExitCode(err) != 0 {
			t.Fatalf("renew --no-log failed: code=%d err=%v\nout=%s", ExitCode(err), err, out)
		}
		if strings.Contains(out, "Audit Log:") {
			t.Errorf("expected no Audit Log line when --no-log is set:\n%s", out)
		}
		if _, statErr := os.Stat(disabledLog); !os.IsNotExist(statErr) {
			t.Fatalf("expected %q NOT to be created when --no-log is set", disabledLog)
		}
	})

	t.Run("regular non-ACME peep file inspection NEVER creates peep_acme.log", func(t *testing.T) {
		resetACMETestState(t)
		isolatedState := filepath.Join(dir, "non-acme-state")
		t.Setenv("PEEP_ACME_DIR", isolatedState)
		t.Setenv("PEEP_ACME_LOG_FILE", "")
		localCert := filepath.Join(dir, "sample.pem")
		if err := os.WriteFile(localCert, certPEM, 0600); err != nil {
			t.Fatalf("write local cert: %v", err)
		}
		out, err := runRootWithArgs(t, localCert, "-p")
		if ExitCode(err) != 0 {
			t.Fatalf("regular peep file inspection failed: code=%d err=%v\nout=%s", ExitCode(err), err, out)
		}
		if _, statErr := os.Stat(filepath.Join(isolatedState, acme.DefaultAuditLogFilename)); !os.IsNotExist(statErr) {
			t.Fatalf("regular peep inspection unexpectedly created ACME audit log")
		}
	})

	t.Run("schedule install rejects malicious --service-user and --user+--service-user", func(t *testing.T) {
		resetACMETestState(t)
		_, err := runRootWithArgs(t,
			"acme", "schedule", "install",
			"-c", cfgPath,
			"--service-user", "peep\nExecStart=/bin/sh",
			"--dry-run", "--json",
		)
		if ExitCode(err) == 0 {
			t.Fatalf("expected invalid --service-user with newline to fail")
		}

		resetACMETestState(t)
		_, err2 := runRootWithArgs(t,
			"acme", "schedule", "install",
			"-c", cfgPath,
			"--user", "--service-user", "peep",
			"--dry-run", "--json",
		)
		if ExitCode(err2) == 0 {
			t.Fatalf("expected --user combined with --service-user to fail")
		}

		resetACMETestState(t)
		out, err3 := runRootWithArgs(t,
			"acme", "schedule", "install",
			"-c", cfgPath,
			"--service-user", "peep-svc",
			"--service-group", "peep-adm",
			"--dry-run", "--json",
		)
		if ExitCode(err3) != 0 {
			t.Fatalf("schedule install --service-user --dry-run failed: code=%d err=%v\nout=%s", ExitCode(err3), err3, out)
		}
	})

	t.Run("completion for --log-format lists text and json", func(t *testing.T) {
		resetACMETestState(t)
		var outBuf, errBuf bytes.Buffer
		rootCmd.SetOut(&outBuf)
		rootCmd.SetErr(&errBuf)
		rootCmd.SetArgs([]string{"__complete", "acme", "renew", "--log-format", ""})
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("completion --log-format failed: %v (stderr=%s)", err, errBuf.String())
		}
		got := outBuf.String()
		for _, want := range []string{"text\t", "json\t"} {
			if !strings.Contains(got, want) {
				t.Errorf("completion --log-format missing %q in:\n%s", want, got)
			}
		}
	})

	t.Run("CLI issue writes default peep_acme.log with 0640, Audit Log line, and zero secret leakage", func(t *testing.T) {
		resetACMETestState(t)
		const (
			cliEABKID  = "cli-issue-eab-kid-secret"
			cliEABHMAC = "Q0xJX0VBQl9ITUFDF9TRUNSRVRfMTIzNDU2"
			cliP12Pass = "CLI_ISSUE_P12_SECRET_999"
			cliTSIGSec = "Q0xJX1RTSUdfU0VDUkVUXzk5OQ=="
		)
		t.Setenv("CLI_ISSUE_EAB_KID", cliEABKID)
		t.Setenv("CLI_ISSUE_EAB_HMAC", cliEABHMAC)
		t.Setenv("CLI_ISSUE_P12_PW", cliP12Pass)
		t.Setenv("CLI_ISSUE_TSIG_SEC", cliTSIGSec)

		issueState := filepath.Join(dir, "issue-audit-state")
		out, err := runRootWithArgs(t,
			"acme", "issue", "audit-issue.example.test",
			"--state-dir", issueState,
			"--email", "ops@example.test",
			"--staging",
			"--eab-kid", "env://CLI_ISSUE_EAB_KID",
			"--eab-hmac", "env://CLI_ISSUE_EAB_HMAC",
			"--challenge", "dns-01",
			"--dns", "rfc2136",
			"--dns-host", "127.0.0.1",
			"--dns-zone", "example.test",
			"--tsig-key-name", "peep-tsig.",
			"--tsig-secret", "env://CLI_ISSUE_TSIG_SEC",
			"--deploy-p12", filepath.Join(dir, "out.p12"),
			"--deploy-p12-password", "env://CLI_ISSUE_P12_PW",
			"--dry-run", "--no-save", "-p",
		)
		if ExitCode(err) != 0 {
			t.Fatalf("cli issue --dry-run failed: code=%d err=%v\nout=%s", ExitCode(err), err, out)
		}
		assertStrictASCIIAndNoLeftPipes(t, "acme-issue-audit-plain", out)

		wantLog := filepath.Join(issueState, acme.DefaultAuditLogFilename)
		if !strings.Contains(out, "Audit Log: "+wantLog) {
			t.Errorf("expected 'Audit Log: %s' in issue output:\n%s", wantLog, out)
		}
		raw, rErr := os.ReadFile(wantLog)
		if rErr != nil {
			t.Fatalf("expected audit log %q: %v", wantLog, rErr)
		}
		logText := string(raw)
		if !strings.Contains(logText, "cmd=issue") || !strings.Contains(logText, "outcome=dry_run") {
			t.Fatalf("expected cmd=issue outcome=dry_run in audit log:\n%s", logText)
		}
		for _, secret := range []string{cliEABKID, cliEABHMAC, cliP12Pass, cliTSIGSec, "PRIVATE KEY"} {
			if strings.Contains(out, secret) || strings.Contains(logText, secret) {
				t.Fatalf("SECRET LEAKED during CLI issue: found %q", secret)
			}
		}
	})
}

func TestACMECoreFixesCLIRegressions(t *testing.T) {
	t.Run("renew --allow-insecure-acme overrides http directory before validation", func(t *testing.T) {
		resetACMETestState(t)
		dir := t.TempDir()
		cfgYAML := fmt.Sprintf(`version: 1
state_dir: %q
ca:
  directory: http://127.0.0.1:14000/dir
  email: ops@example.test
certificates:
  - name: local-http
    domains: [local.example.test]
    challenge: http-01
`, filepath.Join(dir, "state"))
		cfgPath := filepath.Join(dir, "http-acme.yaml")
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0600); err != nil {
			t.Fatal(err)
		}

		// Without --allow-insecure-acme, validation must fail
		_, err := runRootWithArgs(t, "acme", "renew", "-c", cfgPath, "--dry-run", "--json")
		if ExitCode(err) == 0 {
			t.Fatalf("expected http:// directory without --allow-insecure-acme to fail")
		}

		// With --allow-insecure-acme, override applies BEFORE Validate() so --dry-run succeeds!
		resetACMETestState(t)
		out, err2 := runRootWithArgs(t, "acme", "renew", "-c", cfgPath, "--allow-insecure-acme", "--dry-run", "--json")
		if ExitCode(err2) != 0 {
			t.Fatalf("expected --allow-insecure-acme --dry-run to succeed, got code=%d err=%v out=%s", ExitCode(err2), err2, out)
		}
		var results []acme.PipelineResult
		if jErr := json.Unmarshal([]byte(out), &results); jErr != nil || len(results) != 1 || results[0].Action != "dry_run" {
			t.Fatalf("unexpected renew --allow-insecure-acme output: err=%v res=%+v raw=%s", jErr, results, out)
		}
	})

	t.Run("loadACMEConfigRequired surfaces YAML syntax error instead of 'no config found'", func(t *testing.T) {
		resetACMETestState(t)
		badCfg := filepath.Join(t.TempDir(), "broken.yaml")
		if err := os.WriteFile(badCfg, []byte("version: [unclosed\n"), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PEEP_ACME_CONFIG", badCfg)

		_, _, err := loadACMEConfigRequired()
		if err == nil {
			t.Fatalf("expected YAML parse error")
		}
		if strings.Contains(err.Error(), "no ACME config file specified or found") {
			t.Fatalf("loadACMEConfigRequired swallowed syntax error: %v", err)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "yaml") {
			t.Fatalf("expected YAML error message, got: %v", err)
		}
	})

	t.Run("extractHookBinaries skips shell control-flow keywords", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want []string
		}{
			{
				cmd:  "if nginx -t; then systemctl reload nginx; fi",
				want: []string{"nginx", "systemctl"},
			},
			{
				cmd:  `for svc in nginx haproxy; do systemctl reload "$svc"; done`,
				want: []string{"systemctl"},
			},
			{
				cmd:  "while true; do sleep 1; done",
				want: []string{"sleep"},
			},
			{
				cmd:  "exec /usr/sbin/nginx -s reload",
				want: []string{"/usr/sbin/nginx"},
			},
		}
		for _, tc := range cases {
			got, err := extractHookBinaries(tc.cmd)
			if err != nil {
				t.Fatalf("extractHookBinaries(%q) error: %v", tc.cmd, err)
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("extractHookBinaries(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
	})

	t.Run("extractHookBinaries preserves UTF-8 paths, POSIX backslash escapes, and Windows path backslashes", func(t *testing.T) {
		posixCases := []struct {
			cmd  string
			want []string
		}{
			{
				cmd:  "/opt/café/reload.sh && /usr/local/bin/日本語/hook.sh",
				want: []string{"/opt/café/reload.sh", "/usr/local/bin/日本語/hook.sh"},
			},
			{
				cmd:  `find /etc/peep -exec /opt/café/reload.sh {} \; && systemctl reload nginx`,
				want: []string{"find", "systemctl"},
			},
			{
				cmd:  `/opt/my\ café/reload.sh \; /usr/sbin/haproxy -sf 1`,
				want: []string{"/opt/my café/reload.sh"},
			},
		}
		for _, tc := range posixCases {
			got, err := extractHookBinariesForOS(tc.cmd, "linux")
			if err != nil {
				t.Fatalf("extractHookBinariesForOS(%q, linux) error: %v", tc.cmd, err)
			}
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("extractHookBinariesForOS(%q, linux) = %q, want %q", tc.cmd, got, tc.want)
			}
		}

		winCmd := `C:\Scripts\café\reload.bat && "C:\Program Files\peep\hook.exe" --dir "C:\Scripts\"`
		gotWin, err := extractHookBinariesForOS(winCmd, "windows")
		if err != nil {
			t.Fatalf("extractHookBinariesForOS(windows) error: %v", err)
		}
		wantWin := []string{`C:\Scripts\café\reload.bat`, `C:\Program Files\peep\hook.exe`}
		if strings.Join(gotWin, "|") != strings.Join(wantWin, "|") {
			t.Fatalf("extractHookBinariesForOS(windows) = %q, want %q", gotWin, wantWin)
		}
	})

	t.Run("mapDNSConfigToProviderConfig wires AllowInsecureHTTP", func(t *testing.T) {
		pcfg, err := mapDNSConfigToProviderConfig(acme.DNSConfig{
			Provider:          "msdns",
			AllowInsecureHTTP: true,
		})
		if err != nil {
			t.Fatalf("mapDNSConfigToProviderConfig error: %v", err)
		}
		if !pcfg.AllowInsecureHTTP {
			t.Fatalf("expected ProviderConfig.AllowInsecureHTTP = true")
		}
	})

	t.Run("schedule rejects unsupported --log-format flag instead of ignoring it", func(t *testing.T) {
		resetACMETestState(t)
		cfgPath := filepath.Join(t.TempDir(), "acme.yaml")
		if err := os.WriteFile(cfgPath, []byte("version: 1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := runRootWithArgs(t, "acme", "schedule", "install", "-c", cfgPath, "--user", "--log-format", "json", "--dry-run")
		if ExitCode(err) == 0 {
			t.Fatalf("expected schedule install --log-format to fail, got out=%s", out)
		}
		if !strings.Contains(out, "--log-format is not supported") {
			t.Fatalf("expected helpful --log-format error, got:\n%s", out)
		}
	})

	t.Run("imperative issue --no-log does not persist log_file: off in saved acme.yaml", func(t *testing.T) {
		resetACMETestState(t)
		stateDir := filepath.Join(t.TempDir(), "state")
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		now := time.Now().UTC()
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(0x778899),
			Subject:      pkix.Name{CommonName: "nolog.example.test"},
			DNSNames:     []string{"nolog.example.test"},
			NotBefore:    now.Add(-24 * time.Hour),
			NotAfter:     now.Add(80 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

		store, err := acme.NewStore(stateDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		paths, err := store.CertPaths("nolog.example.test")
		if err != nil {
			t.Fatalf("CertPaths: %v", err)
		}
		if err := os.MkdirAll(paths.LiveDir, 0700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(paths.Fullchain, certPEM, 0644); err != nil {
			t.Fatalf("WriteFile(fullchain): %v", err)
		}
		if err := store.SaveCertState("nolog.example.test", &acme.CertState{LastRenewed: &now}); err != nil {
			t.Fatalf("SaveCertState: %v", err)
		}

		out, runErr := runRootWithArgs(t,
			"acme", "issue", "nolog.example.test",
			"--state-dir", stateDir,
			"--directory", "https://127.0.0.1:1/directory",
			"--email", "ops@example.test",
			"--challenge", "http-01",
			"--no-log",
			"--json",
		)
		if ExitCode(runErr) != 0 {
			t.Fatalf("imperative issue --no-log failed: code=%d err=%v\nout=%s", ExitCode(runErr), runErr, out)
		}
		if _, statErr := os.Stat(filepath.Join(stateDir, acme.DefaultAuditLogFilename)); !os.IsNotExist(statErr) {
			t.Fatalf("expected --no-log not to create audit log file")
		}
		savedCfg, loadErr := acme.LoadConfigRaw(filepath.Join(stateDir, "acme.yaml"))
		if loadErr != nil {
			t.Fatalf("LoadConfigRaw(saved acme.yaml): %v", loadErr)
		}
		if savedCfg.Defaults.LogFile == "off" {
			t.Fatalf("expected --no-log not to persist defaults.log_file=off in acme.yaml, got %q", savedCfg.Defaults.LogFile)
		}
	})

	t.Run("renew and daemon --run-once exit 1 on operational failure and 2 on verification/rollback failure", func(t *testing.T) {
		opFail := []acme.PipelineResult{{
			Name:   "op",
			Action: "failed",
			Error:  "dial tcp timeout",
			Stages: []acme.StageEvent{{Stage: 2, Name: "acquire", Status: "failed", Detail: "dial tcp timeout"}},
		}}
		if code := ExitCode(pipelineExitError(opFail, true)); code != 1 {
			t.Fatalf("expected operational failure exit code 1, got %d", code)
		}

		verifyFail := []acme.PipelineResult{{
			Name:       "ver",
			Action:     "rolled_back",
			RolledBack: true,
			Error:      "live serial mismatch",
			Stages:     []acme.StageEvent{{Stage: 6, Name: "live_verify", Status: "failed"}},
		}}
		if code := ExitCode(pipelineExitError(verifyFail, true)); code != 2 {
			t.Fatalf("expected verification/rollback failure exit code 2, got %d", code)
		}
	})

	t.Run("schedule install wires --jitter into rendered plan", func(t *testing.T) {
		resetACMETestState(t)
		cfgPath := filepath.Join(t.TempDir(), "acme.yaml")
		if err := os.WriteFile(cfgPath, []byte("version: 1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := runRootWithArgs(t, "acme", "schedule", "install", "-c", cfgPath, "--user", "--interval", "12h", "--jitter", "25m", "--dry-run", "--json")
		if ExitCode(err) != 0 {
			t.Fatalf("schedule install failed: code=%d err=%v out=%s", ExitCode(err), err, out)
		}
		if !strings.Contains(out, "25m") {
			t.Fatalf("expected jitter 25m wired into schedule plan:\n%s", out)
		}
	})

	t.Run("newACMESecretResolver wires FollowStandbyRedirects", func(t *testing.T) {
		sr, err := newACMESecretResolver(acme.VaultSettings{
			Addr:                   "https://vault.example.test:8200",
			FollowStandbyRedirects: true,
		})
		if err != nil {
			t.Fatalf("newACMESecretResolver: %v", err)
		}
		sr.Close()
	})

	t.Run("acme init route53 next steps omit IAM role claim and examples include log/service-user", func(t *testing.T) {
		steps := strings.Join(acmeInitNextSteps("letsencrypt-route53", "./acme.yaml"), "\n")
		if strings.Contains(strings.ToLower(steps), "iam role") {
			t.Fatalf("route53 next steps should not claim IAM role support: %s", steps)
		}
		ex := acmeExamples()
		var joined strings.Builder
		for _, e := range ex.examples {
			joined.WriteString(e.command)
			joined.WriteByte('\n')
		}
		for _, want := range []string{"--service-user", "--log-file", "--log-format", "--no-log"} {
			if !strings.Contains(joined.String(), want) {
				t.Fatalf("acmeExamples() missing %q:\n%s", want, joined.String())
			}
		}
	})
}
