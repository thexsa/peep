package acme

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadSaveConfigDualJSONAndYAML(t *testing.T) {
	dir := t.TempDir()

	cfg := &Config{
		Version:  1,
		StateDir: filepath.Join(dir, "state"),
		CA: CAConfig{
			Preset: "letsencrypt-staging",
			Email:  "secops@example.com",
		},
		DNS: DNSConfig{
			Provider:           "cloudflare",
			APIToken:           "env://CF_API_TOKEN",
			PropagationTimeout: "2m",
			PollingInterval:    "5s",
		},
		Defaults: CertDefaults{
			KeyAlg:         "ecdsa-p384",
			RenewBefore:    "30d",
			KeepBackups:    7,
			RollbackOnFail: BoolPtr(false),
			VerifyRetries:  4,
			VerifyDelay:    "3s",
			HookTimeout:    "45s",
		},
		Certificates: []ManagedCert{{
			Name:      "web-prod",
			Domains:   []string{"example.com", "*.example.com"},
			Challenge: "dns-01",
			Deploy: DeployConfig{
				FullchainPath: filepath.Join(dir, "fullchain.pem"),
				KeyPath:       filepath.Join(dir, "privkey.pem"),
			},
			VerifyTarget: "127.0.0.1:443",
			VerifySNI:    "example.com",
		}},
	}

	// Save & reload YAML
	yamlPath := filepath.Join(dir, "acme.yaml")
	if err := SaveConfig(yamlPath, cfg); err != nil {
		t.Fatalf("SaveConfig YAML: %v", err)
	}
	loadedYAML, err := LoadConfig(yamlPath)
	if err != nil {
		t.Fatalf("LoadConfig YAML: %v", err)
	}
	if loadedYAML.CA.Preset != "letsencrypt-staging" || loadedYAML.Defaults.KeyAlg != "ecdsa-p384" {
		t.Fatalf("unexpected YAML round-trip values: %+v", loadedYAML)
	}
	if loadedYAML.EffectiveRollbackOnFail(loadedYAML.Certificates[0]) != false {
		t.Fatalf("explicit rollback_on_fail=false was not preserved across YAML round-trip")
	}

	// Save & reload JSON
	jsonPath := filepath.Join(dir, "acme.json")
	if err := SaveConfig(jsonPath, cfg); err != nil {
		t.Fatalf("SaveConfig JSON: %v", err)
	}
	loadedJSON, err := LoadConfig(jsonPath)
	if err != nil {
		t.Fatalf("LoadConfig JSON: %v", err)
	}
	if len(loadedJSON.Certificates) != 1 || loadedJSON.Certificates[0].Name != "web-prod" {
		t.Fatalf("unexpected JSON round-trip certs: %+v", loadedJSON.Certificates)
	}
	if loadedJSON.EffectiveRollbackOnFail(loadedJSON.Certificates[0]) != false {
		t.Fatalf("explicit rollback_on_fail=false was not preserved across JSON round-trip")
	}

	// Verify content-sniffing JSON even without .json extension
	rawJSON, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("read JSON file: %v", err)
	}
	extlessPath := filepath.Join(dir, "acme-config")
	if err := os.WriteFile(extlessPath, rawJSON, 0600); err != nil {
		t.Fatalf("write extless config: %v", err)
	}
	sniffed, err := LoadConfig(extlessPath)
	if err != nil {
		t.Fatalf("LoadConfig content-sniff JSON failed: %v", err)
	}
	if sniffed.Certificates[0].Name != "web-prod" {
		t.Fatalf("unexpected sniffed cert name: %q", sniffed.Certificates[0].Name)
	}
}

func TestGenerateAllPresetsRoundTrip(t *testing.T) {
	presets := AvailablePresets()
	if len(presets) != 6 {
		t.Fatalf("expected 6 presets, got %d", len(presets))
	}

	for _, p := range presets {
		for _, format := range []string{"yaml", "json"} {
			t.Run(p.Name+"-"+format, func(t *testing.T) {
				cfg, rendered, err := GeneratePresetConfig(p.Name, PresetOptions{
					Format: format,
					Email:  "ops@corp.example.com",
				})
				if err != nil {
					t.Fatalf("GeneratePresetConfig(%s, %s): %v", p.Name, format, err)
				}
				if cfg == nil || strings.TrimSpace(rendered) == "" {
					t.Fatalf("expected non-empty config and rendered output")
				}
				reparsed, err := ParseConfigBytes([]byte(rendered), "."+format)
				if err != nil {
					t.Fatalf("rendered %s preset %s failed to re-parse/validate: %v\n%s", format, p.Name, err, rendered)
				}
				if len(reparsed.Certificates) != 1 {
					t.Fatalf("expected 1 sample certificate, got %d", len(reparsed.Certificates))
				}
				if format == "yaml" && !strings.HasPrefix(rendered, "# peep acme configuration:") {
					t.Fatalf("expected helpful YAML comment header for preset %s", p.Name)
				}
			})
		}
	}

	if _, _, err := GeneratePresetConfig("nonexistent-preset", PresetOptions{}); err == nil {
		t.Fatalf("expected error for unknown preset")
	}
}

func TestConfigValidationGuardrails(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(c *Config)
		wantErr string
	}{
		{
			name:    "path traversal cert name",
			mutate:  func(c *Config) { c.Certificates[0].Name = "../evil" },
			wantErr: "forbidden path",
		},
		{
			name:    "slash in cert name",
			mutate:  func(c *Config) { c.Certificates[0].Name = "a/b" },
			wantErr: "must match",
		},
		{
			name:    "duplicate cert name",
			mutate:  func(c *Config) { c.Certificates = append(c.Certificates, c.Certificates[0]) },
			wantErr: "duplicate certificate name",
		},
		{
			name: "wildcard without dns-01",
			mutate: func(c *Config) {
				c.Certificates[0].Domains = []string{"*.example.com"}
				c.Certificates[0].Challenge = "http-01"
			},
			wantErr: `requires challenge "dns-01"`,
		},
		{
			name: "webroot missing path",
			mutate: func(c *Config) {
				c.Certificates[0].Challenge = "webroot"
				c.Certificates[0].Webroot = ""
			},
			wantErr: "webroot path is empty",
		},
		{
			name: "insecure http directory rejected by default",
			mutate: func(c *Config) {
				c.CA.Preset = ""
				c.CA.Directory = "http://acme.internal/directory"
				c.CA.AllowInsecureACME = false
			},
			wantErr: "insecure http://",
		},
		{
			name: "partial EAB rejected",
			mutate: func(c *Config) {
				c.CA.EABKID = "kid-only"
				c.CA.EABHMAC = ""
			},
			wantErr: "both eab_kid and eab_hmac",
		},
		{
			name: "invalid key algorithm",
			mutate: func(c *Config) {
				c.Defaults.KeyAlg = "dsa-1024"
			},
			wantErr: "unsupported key algorithm",
		},
		{
			name: "invalid renew_before percentage",
			mutate: func(c *Config) {
				c.Defaults.RenewBefore = "150%"
			},
			wantErr: "invalid renewal percentage",
		},
		{
			name: "NaN renew_before percentage rejected",
			mutate: func(c *Config) {
				c.Defaults.RenewBefore = "NaN%"
			},
			wantErr: "invalid renewal percentage",
		},
		{
			name: "Inf renew_before percentage rejected",
			mutate: func(c *Config) {
				c.Defaults.RenewBefore = "Inf%"
			},
			wantErr: "invalid renewal percentage",
		},
		{
			name: "Inf day duration rejected",
			mutate: func(c *Config) {
				c.Defaults.RenewBefore = "Infd"
			},
			wantErr: "invalid renewal duration",
		},
		{
			name: "insecure http webhook_url rejected by default",
			mutate: func(c *Config) {
				c.Defaults.WebhookURL = "http://hooks.example.com/acme"
				c.CA.AllowInsecureACME = false
			},
			wantErr: "defaults.webhook_url",
		},
		{
			name: "non-http webhook_url scheme rejected even with allow_insecure_acme",
			mutate: func(c *Config) {
				c.Defaults.WebhookURL = "file:///etc/passwd"
				c.CA.AllowInsecureACME = true
			},
			wantErr: "unsupported scheme",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				Version: 1,
				CA:      CAConfig{Preset: "letsencrypt-staging"},
				Certificates: []ManagedCert{{
					Name:      "app",
					Domains:   []string{"app.example.com"},
					Challenge: "http-01",
				}},
			}
			cfg.ApplyDefaults()
			tc.mutate(cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestResolveDirectoryURLPresets(t *testing.T) {
	tests := []struct {
		preset string
		custom string
		want   string
	}{
		{"letsencrypt", "", "https://acme-v02.api.letsencrypt.org/directory"},
		{"staging", "", "https://acme-staging-v02.api.letsencrypt.org/directory"},
		{"letsencrypt-staging", "", "https://acme-staging-v02.api.letsencrypt.org/directory"},
		{"zerossl", "", "https://acme.zerossl.com/v2/DV90"},
		{"google", "", "https://dv.acme-v02.api.pki.goog/directory"},
		{"google-staging", "", "https://dv.acme-v02.test-api.pki.goog/directory"},
		{"buypass", "", "https://api.buypass.com/acme/directory"},
		{"letsencrypt", "https://vault.internal:8200/v1/pki/acme/directory", "https://vault.internal:8200/v1/pki/acme/directory"},
	}
	for _, tc := range tests {
		got, err := ResolveDirectoryURL(tc.preset, tc.custom)
		if err != nil {
			t.Fatalf("ResolveDirectoryURL(%q, %q): %v", tc.preset, tc.custom, err)
		}
		if got != tc.want {
			t.Fatalf("ResolveDirectoryURL(%q, %q) = %q, want %q", tc.preset, tc.custom, got, tc.want)
		}
	}
}

func TestLiteralResolverAndDurationAndStateDir(t *testing.T) {
	ctx := context.Background()
	res := LiteralResolver{}

	t.Setenv("PEEP_TEST_SECRET", "top-secret-value")
	got, err := res.Resolve(ctx, "env://PEEP_TEST_SECRET")
	if err != nil || got != "top-secret-value" {
		t.Fatalf("env:// resolve got (%q, %v)", got, err)
	}

	secFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secFile, []byte("file-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = res.Resolve(ctx, "file://"+secFile)
	if err != nil || got != "file-secret" {
		t.Fatalf("file:// resolve got (%q, %v)", got, err)
	}
	raw, err := res.ResolveBytes(ctx, "file://"+secFile)
	if err != nil || string(raw) != "file-secret\n" {
		t.Fatalf("file:// ResolveBytes got (%q, %v)", string(raw), err)
	}

	if _, err := res.Resolve(ctx, "vault://secret/data/foo#bar"); err == nil {
		t.Fatalf("expected vault:// to fail cleanly on LiteralResolver")
	}

	d, err := ParseHumanDuration("30d")
	if err != nil || d != 30*24*time.Hour {
		t.Fatalf("ParseHumanDuration(30d) = (%v, %v)", d, err)
	}
	d, err = ParseHumanDuration("2w")
	if err != nil || d != 14*24*time.Hour {
		t.Fatalf("ParseHumanDuration(2w) = (%v, %v)", d, err)
	}

	customState := filepath.Join(t.TempDir(), "custom-acme")
	t.Setenv("PEEP_ACME_DIR", customState)
	if gotDir := DefaultStateDir(); gotDir != customState {
		t.Fatalf("DefaultStateDir() = %q, want %q", gotDir, customState)
	}
}

func TestValidateChallengeTokenSecurity(t *testing.T) {
	valid := "aAbBcCdDeEfFgGhH0123456789_-"
	if err := ValidateChallengeToken(valid); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}

	badTokens := []string{
		"",
		"short",
		"../../../etc/passwd",
		"token/with/slashes123456",
		"token\\backslash12345678",
		"token with spaces 123456",
		strings.Repeat("a", 129),
	}
	for _, tok := range badTokens {
		if err := ValidateChallengeToken(tok); err == nil {
			t.Fatalf("expected malicious/invalid token %q to be rejected", tok)
		}
	}
}

func TestDurationNaNInfVaultStandbyAndRawLoad(t *testing.T) {
	for _, bad := range []string{"NaNd", "Infd", "-Infd", "+Infd", "NaNw", "Infw", "99999999d", "999999w"} {
		if _, err := ParseHumanDuration(bad); err == nil {
			t.Fatalf("ParseHumanDuration(%q) unexpectedly succeeded", bad)
		}
	}

	// VaultSettings.FollowStandbyRedirects round-trips in YAML & JSON
	rawYAML := `version: 1
ca:
  directory: http://127.0.0.1:14000/dir
vault:
  addr: https://vault.example.test:8200
  follow_standby_redirects: true
certificates:
  - name: app
    domains: [app.example.test]
    challenge: http-01
`
	cfgFile := filepath.Join(t.TempDir(), "raw.yaml")
	if err := os.WriteFile(cfgFile, []byte(rawYAML), 0600); err != nil {
		t.Fatal(err)
	}
	// Normal LoadConfig rejects http:// directory
	if _, err := LoadConfig(cfgFile); err == nil {
		t.Fatalf("expected LoadConfig to reject http:// directory without allow_insecure_acme")
	}
	// LoadConfigRaw parses without validating so CLI can apply --allow-insecure-acme
	rawCfg, err := LoadConfigRaw(cfgFile)
	if err != nil {
		t.Fatalf("LoadConfigRaw: %v", err)
	}
	if !rawCfg.Vault.FollowStandbyRedirects {
		t.Fatalf("expected Vault.FollowStandbyRedirects=true after YAML parse")
	}
	rawCfg.CA.AllowInsecureACME = true
	if err := rawCfg.Validate(); err != nil {
		t.Fatalf("Validate after enabling AllowInsecureACME: %v", err)
	}

	// Route 53 preset should not claim unimplemented IAM role support
	_, r53YAML, err := GeneratePresetConfig("letsencrypt-route53", PresetOptions{Format: "yaml"})
	if err != nil {
		t.Fatalf("GeneratePresetConfig(route53): %v", err)
	}
	if strings.Contains(strings.ToLower(r53YAML), "iam role") {
		t.Fatalf("Route 53 preset YAML should not claim IAM role support:\n%s", r53YAML)
	}
}
