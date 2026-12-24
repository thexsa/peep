package certgen

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// CurrentGenConfigVersion is the current schema version for peep gen defaults files.
	CurrentGenConfigVersion = 1
	maxGenConfigFileBytes   = 1 * 1024 * 1024 // 1 MB safety cap
)

// GenSubjectProfile defines reusable X.509 subject defaults and key/AD CS
// preferences for peep gen subcommands.
type GenSubjectProfile struct {
	Country   string `json:"country,omitempty" yaml:"country,omitempty"`
	State     string `json:"state,omitempty" yaml:"state,omitempty"`
	Locality  string `json:"locality,omitempty" yaml:"locality,omitempty"`
	Org       string `json:"org,omitempty" yaml:"org,omitempty"`
	OU        string `json:"ou,omitempty" yaml:"ou,omitempty"`
	Alg       string `json:"alg,omitempty" yaml:"alg,omitempty"`
	KeyFormat string `json:"key_format,omitempty" yaml:"key_format,omitempty"`
	ADCS      *bool  `json:"adcs,omitempty" yaml:"adcs,omitempty"`
}

// ToSubjectSpec converts the subject fields of GenSubjectProfile into a SubjectSpec.
func (p GenSubjectProfile) ToSubjectSpec() SubjectSpec {
	return SubjectSpec{
		Country:            strings.TrimSpace(p.Country),
		Province:           strings.TrimSpace(p.State),
		Locality:           strings.TrimSpace(p.Locality),
		Organization:       strings.TrimSpace(p.Org),
		OrganizationalUnit: strings.TrimSpace(p.OU),
	}
}

// GenConfig is the root configuration schema for reusable peep gen defaults
// and named team OU profiles (supports both YAML and JSON).
type GenConfig struct {
	Version  int                          `json:"version" yaml:"version"`
	Default  GenSubjectProfile            `json:"default" yaml:"default"`
	Profiles map[string]GenSubjectProfile `json:"profiles,omitempty" yaml:"profiles,omitempty"`
}

// DefaultGenConfigPath returns the OS-appropriate default config path for peep gen.
// Precedence:
//  1. PEEP_GEN_CONFIG environment variable (when non-empty)
//  2. Windows: %APPDATA%\peep\gen.yaml (falling back to gen.json if only gen.json exists)
//  3. Unix/macOS/AIX: ~/.config/peep/gen.yaml (falling back to gen.json if only gen.json exists)
func DefaultGenConfigPath() string {
	if envPath := strings.TrimSpace(os.Getenv("PEEP_GEN_CONFIG")); envPath != "" {
		return expandGenConfigTilde(envPath)
	}

	dir := defaultGenConfigDir()
	yamlPath := filepath.Join(dir, "gen.yaml")
	jsonPath := filepath.Join(dir, "gen.json")

	if _, err := os.Stat(yamlPath); err != nil && errors.Is(err, os.ErrNotExist) {
		if _, jErr := os.Stat(jsonPath); jErr == nil {
			return jsonPath
		}
	}
	return yamlPath
}

func defaultGenConfigDir() string {
	if runtime.GOOS == "windows" {
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			return filepath.Join(appData, "peep")
		}
		if cfgDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
			return filepath.Join(cfgDir, "peep")
		}
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".config", "peep")
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
		return filepath.Join(cfgDir, "peep")
	}
	return filepath.Join(".", ".peep")
}

func expandGenConfigTilde(p string) string {
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// LoadGenConfig loads a YAML or JSON peep gen defaults configuration file.
// When path is empty, DefaultGenConfigPath() is used and a missing file returns
// (nil, "", nil). When an explicit path is supplied, a missing file returns an error.
func LoadGenConfig(path string) (*GenConfig, string, error) {
	explicit := strings.TrimSpace(path) != ""
	targetPath := expandGenConfigTilde(strings.TrimSpace(path))
	if !explicit {
		targetPath = DefaultGenConfigPath()
	}

	info, err := os.Stat(targetPath)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return nil, "", nil
		}
		return nil, "", fmt.Errorf("cannot access gen config file %q: %w", targetPath, err)
	}
	if info.IsDir() {
		return nil, "", fmt.Errorf("gen config path %q is a directory", targetPath)
	}

	raw, err := readBoundedFile(targetPath, maxGenConfigFileBytes, "gen config")
	if err != nil {
		return nil, "", err
	}

	cfg, err := parseGenConfigBytes(raw, filepath.Ext(targetPath))
	if err != nil {
		return nil, "", fmt.Errorf("invalid gen config %q: %w", targetPath, err)
	}
	return cfg, targetPath, nil
}

func parseGenConfigBytes(raw []byte, formatHint string) (*GenConfig, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("configuration is empty")
	}

	ext := strings.ToLower(strings.TrimSpace(formatHint))
	isJSON := ext == ".json" || ext == "json" || trimmed[0] == '{'

	var cfg GenConfig
	if isJSON {
		if err := json.Unmarshal(trimmed, &cfg); err != nil {
			return nil, fmt.Errorf("JSON parse error: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(trimmed, &cfg); err != nil {
			return nil, fmt.Errorf("YAML parse error: %w", err)
		}
	}

	if cfg.Version == 0 {
		cfg.Version = CurrentGenConfigVersion
	} else if cfg.Version != CurrentGenConfigVersion {
		return nil, fmt.Errorf("unsupported gen config version %d (supported: %d)", cfg.Version, CurrentGenConfigVersion)
	}

	if err := normalizeAndValidateGenProfile(&cfg.Default, "default"); err != nil {
		return nil, err
	}
	for name, prof := range cfg.Profiles {
		cleanName := strings.TrimSpace(name)
		if cleanName == "" {
			return nil, fmt.Errorf("profile name cannot be empty")
		}
		if err := normalizeAndValidateGenProfile(&prof, fmt.Sprintf("profiles.%s", cleanName)); err != nil {
			return nil, err
		}
		cfg.Profiles[name] = prof
	}

	return &cfg, nil
}

func normalizeAndValidateGenProfile(p *GenSubjectProfile, scope string) error {
	p.Country = strings.TrimSpace(p.Country)
	p.State = strings.TrimSpace(p.State)
	p.Locality = strings.TrimSpace(p.Locality)
	p.Org = strings.TrimSpace(p.Org)
	p.OU = strings.TrimSpace(p.OU)
	p.Alg = strings.ToLower(strings.TrimSpace(p.Alg))
	p.KeyFormat = strings.ToLower(strings.TrimSpace(p.KeyFormat))

	if p.Alg != "" {
		valid := false
		for _, supported := range SupportedKeyAlgorithms() {
			if KeyAlgorithm(p.Alg) == supported {
				valid = true
				break
			}
		}
		if !valid {
			return fmt.Errorf("%s.alg %q is unsupported (supported: ecdsa-p256, ecdsa-p384, ecdsa-p521, ed25519, rsa-2048, rsa-3072, rsa-4096)", scope, p.Alg)
		}
	}
	if p.KeyFormat != "" && KeyFormat(p.KeyFormat) != KeyFormatPKCS8 && KeyFormat(p.KeyFormat) != KeyFormatLegacy {
		return fmt.Errorf("%s.key_format %q is unsupported (supported: pkcs8, legacy)", scope, p.KeyFormat)
	}
	return nil
}

// ResolveGenProfile merges cfg.Default with cfg.Profiles[profileName] using a
// case-insensitive profile lookup. If profileName is empty, cfg.Default is returned.
// If profileName does not exist, an error listing all available profile names is returned.
func ResolveGenProfile(cfg *GenConfig, profileName string) (GenSubjectProfile, error) {
	var base GenSubjectProfile
	if cfg != nil {
		base = cloneGenSubjectProfile(cfg.Default)
	}

	name := strings.TrimSpace(profileName)
	if name == "" {
		return base, nil
	}

	overlay, _, err := LookupGenProfileOverlay(cfg, name)
	if err != nil {
		return GenSubjectProfile{}, err
	}
	return MergeGenSubjectProfiles(base, overlay), nil
}

// LookupGenProfileOverlay locates a named profile in cfg.Profiles (case-insensitively)
// and returns ONLY that profile's fields (without cfg.Default merged in) along with
// its canonical key name.
func LookupGenProfileOverlay(cfg *GenConfig, profileName string) (GenSubjectProfile, string, error) {
	name := strings.TrimSpace(profileName)
	if name == "" {
		return GenSubjectProfile{}, "", nil
	}
	if cfg == nil || len(cfg.Profiles) == 0 {
		return GenSubjectProfile{}, "", fmt.Errorf("team profile %q not found (no profiles configured; run 'peep gen init' to scaffold a config)", name)
	}

	if prof, ok := cfg.Profiles[name]; ok {
		return cloneGenSubjectProfile(prof), name, nil
	}
	for k, prof := range cfg.Profiles {
		if strings.EqualFold(strings.TrimSpace(k), name) {
			return cloneGenSubjectProfile(prof), k, nil
		}
	}

	avail := make([]string, 0, len(cfg.Profiles))
	for k := range cfg.Profiles {
		avail = append(avail, k)
	}
	sort.Strings(avail)
	return GenSubjectProfile{}, "", fmt.Errorf("team profile %q not found (available profiles: %s)", name, strings.Join(avail, ", "))
}

// MergeGenSubjectProfiles overlays non-empty fields of override onto base.
func MergeGenSubjectProfiles(base, override GenSubjectProfile) GenSubjectProfile {
	out := cloneGenSubjectProfile(base)
	if override.Country != "" {
		out.Country = override.Country
	}
	if override.State != "" {
		out.State = override.State
	}
	if override.Locality != "" {
		out.Locality = override.Locality
	}
	if override.Org != "" {
		out.Org = override.Org
	}
	if override.OU != "" {
		out.OU = override.OU
	}
	if override.Alg != "" {
		out.Alg = override.Alg
	}
	if override.KeyFormat != "" {
		out.KeyFormat = override.KeyFormat
	}
	if override.ADCS != nil {
		v := *override.ADCS
		out.ADCS = &v
	}
	return out
}

func cloneGenSubjectProfile(p GenSubjectProfile) GenSubjectProfile {
	out := p
	if p.ADCS != nil {
		v := *p.ADCS
		out.ADCS = &v
	}
	return out
}

func boolPtr(v bool) *bool { return &v }

func sampleGenConfig() GenConfig {
	return GenConfig{
		Version: CurrentGenConfigVersion,
		Default: GenSubjectProfile{
			Country:   "US",
			State:     "California",
			Locality:  "San Francisco",
			Org:       "Example Corp",
			OU:        "Platform Operations",
			Alg:       string(KeyAlgECDSAP256),
			KeyFormat: string(KeyFormatPKCS8),
		},
		Profiles: map[string]GenSubjectProfile{
			"platform": {
				OU: "Platform Operations",
			},
			"web": {
				OU:   "Web Services",
				ADCS: boolPtr(true),
			},
			"app": {
				OU: "Application Services",
			},
			"sre": {
				OU:  "Site Reliability",
				Alg: string(KeyAlgRSA2048),
			},
		},
	}
}

// RenderSampleGenConfig generates a commented YAML or pretty-printed JSON starter
// defaults configuration using RFC 2606 example organization and team OU profiles.
func RenderSampleGenConfig(format string) ([]byte, error) {
	norm := strings.ToLower(strings.TrimSpace(format))
	if norm == "" {
		norm = "yaml"
	}

	switch norm {
	case "yaml", "yml":
		const sampleYAML = `# peep gen defaults & team OU profiles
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
`
		return []byte(sampleYAML), nil

	case "json":
		sample := sampleGenConfig()
		out, err := json.MarshalIndent(sample, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("failed to marshal sample JSON gen config: %w", err)
		}
		return append(out, '\n'), nil

	default:
		return nil, fmt.Errorf("unsupported gen config format %q (supported: yaml, json)", format)
	}
}
