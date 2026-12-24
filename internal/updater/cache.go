package updater

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

const (
	checkInterval = 24 * time.Hour
	cacheFileName = "update_check.json"
	cacheDirName  = ".peep"
)

// cacheEntry represents the cached update check result.
type cacheEntry struct {
	LastCheck     time.Time `json:"last_check"`
	LatestVersion string    `json:"latest_version"`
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

// ShouldCheck returns true if enough time has passed since the
// last update check (> 24 hours) or if no check has been recorded.
func ShouldCheck() bool {
	entry, err := readCache()
	if err != nil {
		return true
	}
	return time.Since(entry.LastCheck) > checkInterval
}

// SaveCheckResult writes the latest version and current timestamp atomically
// to the cache file with 0600 permissions.
func SaveCheckResult(latestVersion string) error {
	path, err := cachePath()
	if err != nil {
		return err
	}

	entry := cacheEntry{
		LastCheck:     time.Now(),
		LatestVersion: latestVersion,
	}

	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return err
	}

	return writeFileAtomic(path, data, 0600)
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

// GetCachedResult returns the cached latest version if the cache
// is still fresh (within the check interval).
func GetCachedResult() (string, bool) {
	entry, err := readCache()
	if err != nil {
		return "", false
	}
	if time.Since(entry.LastCheck) > checkInterval {
		return "", false
	}
	if !IsValidSemVer(entry.LatestVersion) {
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
