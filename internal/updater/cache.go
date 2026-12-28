package updater

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	checkInterval        = 1 * time.Hour
	failureRetryInterval = 15 * time.Minute
	cacheFileName        = "update_check.json"
	cacheDirName         = ".peep"
)

// cacheEntry represents the cached update check result.
type cacheEntry struct {
	LastCheck     time.Time `json:"last_check"`
	LatestVersion string    `json:"latest_version"`
	ETag          string    `json:"etag,omitempty"`
	ReleaseURL    string    `json:"release_url,omitempty"`
	LastFailed    bool      `json:"last_failed,omitempty"`
}

// CacheDir returns ~/.peep/, creating it with user-private 0700 permissions if needed.
func CacheDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, cacheDirName)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return dir, nil
}

// cachePath returns the full path to the cache file.
func cachePath() (string, error) {
	dir, err := CacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, cacheFileName), nil
}

// ShouldCheck returns true if enough time has passed since the last update
// check (> 1 hour on success, > 15 minutes after a failed check) or if no
// check has been recorded.
func ShouldCheck() bool {
	entry, err := readCache()
	if err != nil {
		return true
	}
	if entry.LastFailed {
		return time.Since(entry.LastCheck) > failureRetryInterval
	}
	return time.Since(entry.LastCheck) > checkInterval
}

func writeCacheEntry(entry cacheEntry) error {
	path, err := cachePath()
	if err != nil {
		return err
	}

	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return err
	}

	return writeFileAtomic(path, data, 0600)
}

// SaveCheckInfo writes the latest release metadata (version, ETag, release URL)
// and current timestamp atomically to the cache file with 0600 permissions.
func SaveCheckInfo(info *UpdateInfo) error {
	if info == nil {
		return fmt.Errorf("cannot save nil update info")
	}
	return writeCacheEntry(cacheEntry{
		LastCheck:     time.Now(),
		LatestVersion: NormalizeVersion(info.LatestVersion),
		ETag:          strings.TrimSpace(info.ETag),
		ReleaseURL:    strings.TrimSpace(info.ReleaseURL),
		LastFailed:    false,
	})
}

// SaveCheckResult writes the latest version and current timestamp atomically
// to the cache file with 0600 permissions.
func SaveCheckResult(latestVersion string) error {
	normVer := NormalizeVersion(latestVersion)
	entry := cacheEntry{
		LastCheck:     time.Now(),
		LatestVersion: normVer,
		LastFailed:    false,
	}
	if prev, err := readCache(); err == nil && prev != nil && NormalizeVersion(prev.LatestVersion) == normVer {
		entry.ETag = prev.ETag
		entry.ReleaseURL = prev.ReleaseURL
	}
	return writeCacheEntry(entry)
}

// RecordCheckFailure records a failed update check timestamp atomically (0600)
// so background checks back off for 15 minutes while preserving any previously
// cached LatestVersion, ETag, and ReleaseURL.
func RecordCheckFailure() error {
	entry := cacheEntry{
		LastCheck:  time.Now(),
		LastFailed: true,
	}
	if prev, err := readCache(); err == nil && prev != nil {
		entry.LatestVersion = prev.LatestVersion
		entry.ETag = prev.ETag
		entry.ReleaseURL = prev.ReleaseURL
	}
	return writeCacheEntry(entry)
}

func writeFileAtomic(destPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".peep-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		if _, statErr := os.Stat(tmpPath); statErr == nil {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, destPath)
}

// GetCachedResult returns the cached latest version if a valid version is
// recorded and the cache is still within its 1-hour freshness window (or
// 15-minute backoff window after a transient check failure).
func GetCachedResult() (string, bool) {
	entry, err := readCache()
	if err != nil {
		return "", false
	}
	if !IsValidSemVer(entry.LatestVersion) {
		return "", false
	}
	elapsed := time.Since(entry.LastCheck)
	if entry.LastFailed {
		if elapsed > failureRetryInterval {
			return "", false
		}
		return entry.LatestVersion, true
	}
	if elapsed > checkInterval {
		return "", false
	}
	return entry.LatestVersion, true
}

// readCache reads and parses the cache file.
func readCache() (*cacheEntry, error) {
	path, err := cachePath()
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var entry cacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return nil, err
	}

	return &entry, nil
}
