package updater

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// execCommand, githubAPIURL, and releaseBaseURL are variables so they can be overridden in unit tests.
var (
	execCommand    = exec.Command
	githubAPIURL   = "https://api.github.com/repos/" + githubRepo + "/releases/latest"
	releaseBaseURL = "https://github.com/" + githubRepo + "/releases/download"
	semverTagRe    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	semverIdentRe  = regexp.MustCompile(`^[0-9A-Za-z.-]+$`)
)

const (
	githubRepo             = "thexsa/peep"
	brewFormula            = "thexsa/tap/peep"
	updateTimeout          = 10 * time.Second
	maxBinaryDownloadBytes = 100 * 1024 * 1024 // 100 MB safety cap
	maxChecksumsFileBytes  = 1 * 1024 * 1024   // 1 MB safety cap
)

// IsValidSemVer reports whether v (with or without a leading "v") matches
// strict MAJOR.MINOR.PATCH[-prerelease] syntax.
func IsValidSemVer(v string) bool {
	return semverTagRe.MatchString(strings.TrimPrefix(v, "v"))
}

func newUpdaterHTTPClient(timeout time.Duration) *http.Client {
	var transport *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		transport = dt.Clone()
	} else {
		transport = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		if transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
			transport.TLSClientConfig.MinVersion = tls.VersionTLS12
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("refusing redirect to non-HTTPS URL scheme %q", req.URL.Scheme)
			}
			return nil
		},
	}
}

// InstallMethod describes how peep was installed.
type InstallMethod int

const (
	InstallGitHubBinary InstallMethod = iota
	InstallHomebrew
	InstallDevBuild
)

func (m InstallMethod) String() string {
	switch m {
	case InstallGitHubBinary:
		return "GitHub binary"
	case InstallHomebrew:
		return "Homebrew"
	case InstallDevBuild:
		return "dev build"
	default:
		return "unknown"
	}
}

// UpdateInfo holds the result of a version check against GitHub.
type UpdateInfo struct {
	CurrentVersion  string        `json:"current_version"`
	LatestVersion   string        `json:"latest_version"`
	UpdateAvailable bool          `json:"update_available"`
	ReleaseURL      string        `json:"release_url"`
	InstallMethod   InstallMethod `json:"install_method"`
	Force           bool          `json:"-"`
	InstalledPath   string        `json:"-"`
	ETag            string        `json:"-"`
}

// CleanupOldBinary removes any leftover <executable>.old file left behind from
// a previous Windows self-update.
func CleanupOldBinary() {
	if runtime.GOOS != "windows" {
		return
	}
	execPath, err := os.Executable()
	if err != nil {
		return
	}
	cleanupOldBinaryAt(execPath)
}

func cleanupOldBinaryAt(execPath string) {
	if execPath == "" {
		return
	}
	if !strings.HasSuffix(strings.ToLower(execPath), ".old") {
		_ = os.Remove(execPath + ".old")
	}
	if resolved, err := filepath.EvalSymlinks(execPath); err == nil && resolved != "" && resolved != execPath {
		if !strings.HasSuffix(strings.ToLower(resolved), ".old") {
			_ = os.Remove(resolved + ".old")
		}
	}
}

type githubRelease struct {
	TagName string        `json:"tag_name"`
	HTMLURL string        `json:"html_url"`
	Assets  []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

// CheckForUpdate queries the GitHub Releases API for the latest version.
func CheckForUpdate(currentVersion string) (*UpdateInfo, error) {
	method := DetectInstallMethod(currentVersion)

	info := &UpdateInfo{
		CurrentVersion: NormalizeVersion(currentVersion),
		InstallMethod:  method,
	}

	client := newUpdaterHTTPClient(updateTimeout)
	defer client.CloseIdleConnections()
	req, err := http.NewRequest("GET", githubAPIURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("User-Agent", "peep/"+currentVersion)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to check for updates: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}

	var release githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxChecksumsFileBytes)).Decode(&release); err != nil {
		return nil, fmt.Errorf("failed to parse GitHub response: %w", err)
	}

	normLatest := NormalizeVersion(release.TagName)
	if !IsValidSemVer(normLatest) {
		return nil, fmt.Errorf("GitHub API returned invalid release version %q", release.TagName)
	}
	info.LatestVersion = normLatest
	info.ReleaseURL = release.HTMLURL
	info.UpdateAvailable = IsNewer(info.CurrentVersion, info.LatestVersion)
	info.ETag = strings.TrimSpace(resp.Header.Get("ETag"))

	return info, nil
}

// CheckForUpdateWithCache queries the GitHub Releases API with conditional ETag
// (If-None-Match) headers when a valid cached entry exists, refreshing the
// local cache on 200 OK / 304 Not Modified and recording a 15-minute failure
// backoff on network, HTTP, or payload errors.
func CheckForUpdateWithCache(currentVersion string) (*UpdateInfo, error) {
	method := DetectInstallMethod(currentVersion)
	normCurrent := NormalizeVersion(currentVersion)

	var cachedEntry *cacheEntry
	if entry, err := readCache(); err == nil && entry != nil {
		cachedEntry = entry
	}

	client := newUpdaterHTTPClient(updateTimeout)
	defer client.CloseIdleConnections()
	req, err := http.NewRequest("GET", githubAPIURL, nil)
	if err != nil {
		_ = RecordCheckFailure()
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("User-Agent", "peep/"+currentVersion)

	var sentETag, cachedLatest string
	if cachedEntry != nil {
		etag := strings.TrimSpace(cachedEntry.ETag)
		normCached := NormalizeVersion(cachedEntry.LatestVersion)
		if etag != "" && IsValidSemVer(normCached) {
			sentETag = etag
			cachedLatest = normCached
			req.Header.Set("If-None-Match", sentETag)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		_ = RecordCheckFailure()
		return nil, fmt.Errorf("failed to check for updates: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified && sentETag != "" {
		etag := strings.TrimSpace(resp.Header.Get("ETag"))
		if etag == "" {
			etag = sentETag
		}
		info := &UpdateInfo{
			CurrentVersion:  normCurrent,
			LatestVersion:   cachedLatest,
			UpdateAvailable: IsNewer(normCurrent, cachedLatest),
			ReleaseURL:      cachedEntry.ReleaseURL,
			InstallMethod:   method,
			ETag:            etag,
		}
		_ = SaveCheckInfo(info)
		return info, nil
	}

	if resp.StatusCode != http.StatusOK {
		_ = RecordCheckFailure()
		return nil, fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}

	var release githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxChecksumsFileBytes)).Decode(&release); err != nil {
		_ = RecordCheckFailure()
		return nil, fmt.Errorf("failed to parse GitHub response: %w", err)
	}

	normLatest := NormalizeVersion(release.TagName)
	if !IsValidSemVer(normLatest) {
		_ = RecordCheckFailure()
		return nil, fmt.Errorf("GitHub API returned invalid release version %q", release.TagName)
	}

	info := &UpdateInfo{
		CurrentVersion:  normCurrent,
		LatestVersion:   normLatest,
		UpdateAvailable: IsNewer(normCurrent, normLatest),
		ReleaseURL:      release.HTMLURL,
		InstallMethod:   method,
		ETag:            strings.TrimSpace(resp.Header.Get("ETag")),
	}
	_ = SaveCheckInfo(info)
	return info, nil
}

// DetectInstallMethod determines how peep was installed by examining the running binary path.
func DetectInstallMethod(currentVersion string) InstallMethod {
	if currentVersion == "dev" || currentVersion == "" {
		return InstallDevBuild
	}

	execPath, err := os.Executable()
	if err != nil {
		return InstallGitHubBinary
	}

	resolvedPath, err := filepath.EvalSymlinks(execPath)
	if err != nil {
		resolvedPath = execPath
	}

	return detectInstallMethodForPath(currentVersion, runtime.GOOS, resolvedPath)
}

func detectInstallMethodForPath(currentVersion, goos, resolvedPath string) InstallMethod {
	if currentVersion == "dev" || currentVersion == "" {
		return InstallDevBuild
	}
	if goos != "windows" {
		lower := strings.ToLower(filepath.ToSlash(resolvedPath))

		// Homebrew paths: /opt/homebrew/Cellar/, /usr/local/Cellar/,
		// /home/linuxbrew/.linuxbrew/Cellar/
		if strings.Contains(lower, "/cellar/") ||
			strings.Contains(lower, "/homebrew/") ||
			strings.Contains(lower, "/linuxbrew/") ||
			strings.Contains(lower, "/.linuxbrew/") {
			return InstallHomebrew
		}
	}

	return InstallGitHubBinary
}

// PerformUpdate downloads, verifies, and installs the latest version of peep.
func PerformUpdate(info *UpdateInfo) error {
	switch info.InstallMethod {
	case InstallHomebrew:
		if err := updateViaHomebrew(info.Force); err != nil {
			return err
		}
		if p, err := exec.LookPath("peep"); err == nil {
			info.InstalledPath = p
		}
		return nil
	case InstallGitHubBinary:
		return updateViaGitHub(info)
	case InstallDevBuild:
		return fmt.Errorf("dev build detected — update from source: git pull && make build")
	default:
		return fmt.Errorf("unknown install method")
	}
}

func updateViaHomebrew(force bool) error {
	brewCmd := "upgrade"
	if force {
		brewCmd = "reinstall"
	}
	cmd := execCommand("brew", brewCmd, brewFormula)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// FetchExpectedSHA256 downloads checksums-sha256.txt for the given release version
// and extracts the verified 64-character hex SHA-256 digest for assetName.
func FetchExpectedSHA256(version, assetName string) (string, error) {
	normVer := NormalizeVersion(version)
	if !IsValidSemVer(normVer) {
		return "", fmt.Errorf("invalid release version %q", version)
	}
	checksumsURL := fmt.Sprintf("%s/v%s/checksums-sha256.txt", strings.TrimRight(releaseBaseURL, "/"), normVer)

	client := newUpdaterHTTPClient(updateTimeout)
	defer client.CloseIdleConnections()
	resp, err := client.Get(checksumsURL)
	if err != nil {
		return "", fmt.Errorf("failed to download checksums-sha256.txt: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("checksums-sha256.txt returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumsFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("failed to read checksums-sha256.txt: %w", err)
	}
	if len(body) > maxChecksumsFileBytes {
		return "", fmt.Errorf("checksums-sha256.txt exceeded 1 MB limit")
	}

	return parseChecksumForAsset(string(body), assetName)
}

func parseChecksumForAsset(checksumsContent, assetName string) (string, error) {
	for _, line := range strings.Split(checksumsContent, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		fileField := strings.TrimPrefix(fields[len(fields)-1], "*")
		if fileField == assetName || strings.HasSuffix(fileField, "/"+assetName) {
			digest := strings.ToLower(fields[0])
			if len(digest) != 64 {
				return "", fmt.Errorf("invalid SHA-256 digest length for %s", assetName)
			}
			if _, err := hex.DecodeString(digest); err != nil {
				return "", fmt.Errorf("invalid hex SHA-256 digest for %s: %w", assetName, err)
			}
			return digest, nil
		}
	}
	return "", fmt.Errorf("no SHA-256 entry found for %s in checksums-sha256.txt", assetName)
}

// downloadAndVerifyBinary streams downloadURL into dst while enforcing a 100 MB
// size cap and verifying that the payload matches expectedSHA256.
func downloadAndVerifyBinary(downloadURL, expectedSHA256, assetName string, dst io.Writer) (string, error) {
	client := newUpdaterHTTPClient(120 * time.Second)
	defer client.CloseIdleConnections()
	resp, err := client.Get(downloadURL)
	if err != nil {
		return "", fmt.Errorf("failed to download update: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(dst, hasher), io.LimitReader(resp.Body, maxBinaryDownloadBytes+1))
	if err != nil {
		return "", fmt.Errorf("failed to write update: %w", err)
	}
	if written > maxBinaryDownloadBytes {
		return "", fmt.Errorf("downloaded binary exceeded %d MB safety limit", maxBinaryDownloadBytes/(1024*1024))
	}

	actualSHA256 := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actualSHA256, expectedSHA256) {
		return "", fmt.Errorf("SHA-256 checksum mismatch for %s (expected %s, got %s)", assetName, expectedSHA256, actualSHA256)
	}
	return actualSHA256, nil
}

// updateViaGitHub downloads the latest release binary from GitHub, verifies its
// SHA-256 checksum against checksums-sha256.txt, and replaces the current executable.
func updateViaGitHub(info *UpdateInfo) error {
	execPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("cannot determine executable path: %w", err)
	}
	execPath, err = filepath.EvalSymlinks(execPath)
	if err != nil {
		return fmt.Errorf("cannot resolve executable path: %w", err)
	}
	return updateViaGitHubToPath(info, execPath)
}

func updateViaGitHubToPath(info *UpdateInfo, execPath string) error {
	if !IsValidSemVer(info.LatestVersion) {
		return fmt.Errorf("invalid release version %q", info.LatestVersion)
	}
	assetName := binaryAssetName()

	expectedSHA256, err := FetchExpectedSHA256(info.LatestVersion, assetName)
	if err != nil {
		return fmt.Errorf("cannot verify release integrity: %w", err)
	}

	downloadURL, err := findAssetURL(info.LatestVersion, assetName)
	if err != nil {
		return err
	}

	dir := filepath.Dir(execPath)
	tmpFile, err := os.CreateTemp(dir, "peep-update-*")
	if err != nil {
		return fmt.Errorf("cannot create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	defer func() {
		if _, statErr := os.Stat(tmpPath); statErr == nil {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := downloadAndVerifyBinary(downloadURL, expectedSHA256, assetName, tmpFile); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to finalize downloaded binary: %w", err)
	}

	if err := os.Chmod(tmpPath, 0755); err != nil {
		return fmt.Errorf("cannot set executable permission: %w", err)
	}

	if runtime.GOOS == "windows" {
		oldPath := execPath + ".old"
		_ = os.Remove(oldPath)
		if err := os.Rename(execPath, oldPath); err != nil {
			return fmt.Errorf("cannot rename current binary: %w", err)
		}
		if err := os.Rename(tmpPath, execPath); err != nil {
			_ = os.Rename(oldPath, execPath)
			return fmt.Errorf("cannot install new binary: %w", err)
		}
		_ = os.Remove(oldPath)
	} else {
		if err := os.Rename(tmpPath, execPath); err != nil {
			return fmt.Errorf("cannot replace binary: %w", err)
		}
	}

	info.InstalledPath = execPath
	return nil
}

// findAssetURL queries the GitHub release for the correct binary asset URL.
func findAssetURL(version, assetName string) (string, error) {
	normVer := NormalizeVersion(version)
	if !IsValidSemVer(normVer) {
		return "", fmt.Errorf("invalid release version %q", version)
	}
	tag := "v" + normVer
	url := fmt.Sprintf("%s/%s/%s", strings.TrimRight(releaseBaseURL, "/"), tag, assetName)

	client := newUpdaterHTTPClient(updateTimeout)
	defer client.CloseIdleConnections()
	resp, err := client.Head(url)
	if err != nil {
		return "", fmt.Errorf("cannot reach download URL: %w", err)
	}
	resp.Body.Close()

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect {
		return url, nil
	}

	return "", fmt.Errorf("asset %q not found in release v%s (HTTP %d)", assetName, normVer, resp.StatusCode)
}

func binaryAssetName() string {
	name := fmt.Sprintf("peep-%s-%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// NormalizeVersion strips whitespace and a leading "v" from version strings.
func NormalizeVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

// IsNewer returns true if latest is strictly newer than current per SemVer 2.0.0
// (handling pre-release tags so a stable release is never downgraded to a pre-release,
// while upgrading from a pre-release to its final stable release works cleanly).
func IsNewer(current, latest string) bool {
	current = NormalizeVersion(current)
	latest = NormalizeVersion(latest)
	if current == "" || current == "dev" || latest == "" || latest == "dev" {
		return false
	}
	if !IsValidSemVer(latest) {
		return false
	}
	if current == latest {
		return false
	}

	cCore, cPre, cOK := splitSemVer(current)
	lCore, lPre, lOK := splitSemVer(latest)
	if !cOK || !lOK {
		return false
	}

	maxCore := len(cCore)
	if len(lCore) > maxCore {
		maxCore = len(lCore)
	}
	for i := 0; i < maxCore; i++ {
		var cVal, lVal int
		if i < len(cCore) {
			cVal = cCore[i]
		}
		if i < len(lCore) {
			lVal = lCore[i]
		}
		if lVal > cVal {
			return true
		}
		if lVal < cVal {
			return false
		}
	}

	// Core numeric versions are equal: stable (empty pre-release) > pre-release.
	if cPre == "" && lPre == "" {
		return false
	}
	if cPre != "" && lPre == "" {
		return true // e.g., 0.9.0-rc1 -> 0.9.0
	}
	if cPre == "" && lPre != "" {
		return false // never downgrade 0.9.0 -> 0.9.0-beta.1
	}

	return comparePreRelease(cPre, lPre) < 0
}

func splitSemVer(v string) ([]int, string, bool) {
	// Strip +build metadata per SemVer 2.0.0 §10
	if plusIdx := strings.IndexByte(v, '+'); plusIdx != -1 {
		meta := v[plusIdx+1:]
		if meta == "" || !semverIdentRe.MatchString(meta) {
			return nil, "", false
		}
		v = v[:plusIdx]
	}
	if !semverTagRe.MatchString(v) {
		return nil, "", false
	}
	var pre string
	if dashIdx := strings.IndexByte(v, '-'); dashIdx != -1 {
		pre = v[dashIdx+1:]
		v = v[:dashIdx]
	}
	rawParts := strings.Split(v, ".")
	if len(rawParts) != 3 {
		return nil, "", false
	}
	nums := make([]int, len(rawParts))
	for i, p := range rawParts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, "", false
		}
		nums[i] = n
	}
	return nums, pre, true
}

// comparePreRelease returns -1 if a < b, 0 if a == b, +1 if a > b per SemVer 2.0.0 §11.
func comparePreRelease(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	minLen := len(aParts)
	if len(bParts) < minLen {
		minLen = len(bParts)
	}
	for i := 0; i < minLen; i++ {
		if aParts[i] == bParts[i] {
			continue
		}
		aNum, aErr := strconv.Atoi(aParts[i])
		bNum, bErr := strconv.Atoi(bParts[i])
		switch {
		case aErr == nil && bErr == nil:
			if aNum < bNum {
				return -1
			}
			return 1
		case aErr == nil && bErr != nil:
			return -1 // numeric identifiers have lower precedence than non-numeric
		case aErr != nil && bErr == nil:
			return 1
		default:
			if aParts[i] < bParts[i] {
				return -1
			}
			return 1
		}
	}
	if len(aParts) < len(bParts) {
		return -1
	}
	if len(aParts) > len(bParts) {
		return 1
	}
	return 0
}
