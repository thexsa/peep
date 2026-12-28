package updater

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func isolateCacheHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func TestCleanupOldBinaryAt_ResolvesSymlinks(t *testing.T) {
	t.Run("removes resolved .old target when running via symlink shim", func(t *testing.T) {
		realDir := t.TempDir()
		shimDir := t.TempDir()

		realExe := filepath.Join(realDir, "peep.exe")
		realOld := realExe + ".old"
		if err := os.WriteFile(realExe, []byte("current"), 0755); err != nil {
			t.Fatalf("WriteFile(realExe): %v", err)
		}
		if err := os.WriteFile(realOld, []byte("previous"), 0755); err != nil {
			t.Fatalf("WriteFile(realOld): %v", err)
		}

		shimExe := filepath.Join(shimDir, "peep.exe")
		if err := os.Symlink(realExe, shimExe); err != nil {
			t.Skipf("symlinks unavailable in test environment: %v", err)
		}

		cleanupOldBinaryAt(shimExe)

		if _, err := os.Stat(realOld); !os.IsNotExist(err) {
			t.Fatalf("expected symlink-resolved %s to be removed, stat err = %v", realOld, err)
		}
		if _, err := os.Stat(realExe); err != nil {
			t.Fatalf("expected active %s to remain intact, stat err = %v", realExe, err)
		}
	})

	t.Run("does not append .old when running from a .old binary", func(t *testing.T) {
		dir := t.TempDir()
		oldExe := filepath.Join(dir, "peep.exe.old")
		doubleOld := oldExe + ".old"
		if err := os.WriteFile(oldExe, []byte("old"), 0755); err != nil {
			t.Fatalf("WriteFile(oldExe): %v", err)
		}
		if err := os.WriteFile(doubleOld, []byte("sentinel"), 0755); err != nil {
			t.Fatalf("WriteFile(doubleOld): %v", err)
		}

		cleanupOldBinaryAt(oldExe)

		if _, err := os.Stat(doubleOld); err != nil {
			t.Fatalf("expected %s not to be touched when execPath ends in .old: %v", doubleOld, err)
		}
	})
}

func TestDetectInstallMethodForPath_SegmentMatching(t *testing.T) {
	cases := []struct {
		name           string
		currentVersion string
		goos           string
		resolvedPath   string
		want           InstallMethod
	}{
		{
			name:           "dev version always reports InstallDevBuild",
			currentVersion: "dev",
			goos:           "darwin",
			resolvedPath:   "/opt/homebrew/Cellar/peep/1.0.0/bin/peep",
			want:           InstallDevBuild,
		},
		{
			name:           "empty version always reports InstallDevBuild",
			currentVersion: "",
			goos:           "linux",
			resolvedPath:   "/usr/local/bin/peep",
			want:           InstallDevBuild,
		},
		{
			name:           "macOS Apple Silicon Homebrew Cellar path",
			currentVersion: "1.0.0",
			goos:           "darwin",
			resolvedPath:   "/opt/homebrew/Cellar/peep/1.0.0/bin/peep",
			want:           InstallHomebrew,
		},
		{
			name:           "macOS Intel Homebrew Cellar path",
			currentVersion: "1.0.0",
			goos:           "darwin",
			resolvedPath:   "/usr/local/Cellar/peep/1.0.0/bin/peep",
			want:           InstallHomebrew,
		},
		{
			name:           "Linuxbrew system prefix",
			currentVersion: "1.0.0",
			goos:           "linux",
			resolvedPath:   "/home/linuxbrew/.linuxbrew/Cellar/peep/1.0.0/bin/peep",
			want:           InstallHomebrew,
		},
		{
			name:           "Linuxbrew user home dot-prefix without Cellar",
			currentVersion: "1.0.0",
			goos:           "linux",
			resolvedPath:   "/home/alice/.linuxbrew/bin/peep",
			want:           InstallHomebrew,
		},
		{
			name:           "Linuxbrew custom /opt/linuxbrew prefix",
			currentVersion: "1.0.0",
			goos:           "linux",
			resolvedPath:   "/opt/linuxbrew/bin/peep",
			want:           InstallHomebrew,
		},
		{
			name:           "arbitrary substring cellar in folder name is NOT Homebrew",
			currentVersion: "1.0.0",
			goos:           "linux",
			resolvedPath:   "/home/alice/wine-cellar-tools/peep",
			want:           InstallGitHubBinary,
		},
		{
			name:           "arbitrary substring homebrew in folder name is NOT Homebrew",
			currentVersion: "1.0.0",
			goos:           "darwin",
			resolvedPath:   "/Users/alice/my-homebrew-scripts/peep",
			want:           InstallGitHubBinary,
		},
		{
			name:           "arbitrary substring linuxbrew in folder name is NOT Homebrew",
			currentVersion: "1.0.0",
			goos:           "linux",
			resolvedPath:   "/opt/linuxbrew-mirror/peep",
			want:           InstallGitHubBinary,
		},
		{
			name:           "Windows path containing homebrew user folder is NOT Homebrew",
			currentVersion: "1.0.0",
			goos:           "windows",
			resolvedPath:   `C:\Users\homebrew\AppData\Local\Programs\peep\peep.exe`,
			want:           InstallGitHubBinary,
		},
		{
			name:           "standard /usr/local/bin GitHub binary",
			currentVersion: "1.0.0",
			goos:           "linux",
			resolvedPath:   "/usr/local/bin/peep",
			want:           InstallGitHubBinary,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := detectInstallMethodForPath(tc.currentVersion, tc.goos, tc.resolvedPath); got != tc.want {
				t.Errorf("detectInstallMethodForPath(%q, %q, %q) = %v, want %v",
					tc.currentVersion, tc.goos, tc.resolvedPath, got, tc.want)
			}
		})
	}
}

func TestPowerShellSingleEntryPathConcatenation_Regression(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; structural regression checks covered in TestPinnedWindowsSystemBinariesAndPathRegExpandSZ")
	}

	script := `$cur = '%USERPROFILE%\AppData\Local\Microsoft\WindowsApps'; ` +
		`$env:PEEP_TARGET_DIR = 'C:\Users\alice\AppData\Local\Programs\peep'; ` +
		`$parts = @(); if (-not [string]::IsNullOrWhiteSpace($cur)) { $parts = @(($cur -split ';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) }; ` +
		`$next = if ($parts.Count -eq 0) { $env:PEEP_TARGET_DIR } else { ($parts + $env:PEEP_TARGET_DIR) -join ';' }; ` +
		`Write-Output $next`

	pwshHome := t.TempDir()
	cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Env = append(os.Environ(),
		"HOME="+pwshHome,
		"XDG_CONFIG_HOME="+filepath.Join(pwshHome, "config"),
		"XDG_DATA_HOME="+filepath.Join(pwshHome, "data"),
		"XDG_CACHE_HOME="+filepath.Join(pwshHome, "cache"),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pwsh execution failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	got := strings.TrimSpace(string(out))
	want := `%USERPROFILE%\AppData\Local\Microsoft\WindowsApps;C:\Users\alice\AppData\Local\Programs\peep`
	if got != want {
		t.Fatalf("single-entry PATH join = %q, want %q", got, want)
	}
}

func TestCheckForUpdateWithCache_ETag304AndFailureBackoff(t *testing.T) {
	origAPI := githubAPIURL
	defer func() { githubAPIURL = origAPI }()

	t.Run("200 OK stores ETag and ShouldCheck stays false within 1h", func(t *testing.T) {
		isolateCacheHome(t)

		if !ShouldCheck() {
			t.Fatal("expected ShouldCheck() == true before any cache exists")
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if inm := r.Header.Get("If-None-Match"); inm != "" {
				t.Errorf("unexpected If-None-Match on initial check: %q", inm)
			}
			w.Header().Set("ETag", `W/"etag-v1.0.1"`)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tag_name":"v1.0.1","html_url":"https://github.com/thexsa/peep/releases/tag/v1.0.1"}`))
		}))
		defer srv.Close()
		githubAPIURL = srv.URL

		info, err := CheckForUpdateWithCache("1.0.0")
		if err != nil {
			t.Fatalf("CheckForUpdateWithCache error: %v", err)
		}
		if info.LatestVersion != "1.0.1" || !info.UpdateAvailable || info.ETag != `W/"etag-v1.0.1"` {
			t.Fatalf("unexpected UpdateInfo: %+v", info)
		}
		if ShouldCheck() {
			t.Fatal("expected ShouldCheck() == false immediately after successful 200 OK check")
		}
		gotVer, ok := GetCachedResult()
		if !ok || gotVer != "1.0.1" {
			t.Fatalf("GetCachedResult() = (%q, %v), want (\"1.0.1\", true)", gotVer, ok)
		}

		entry, err := readCache()
		if err != nil {
			t.Fatalf("readCache error: %v", err)
		}
		if entry.ETag != `W/"etag-v1.0.1"` || entry.ReleaseURL != "https://github.com/thexsa/peep/releases/tag/v1.0.1" || entry.LastFailed {
			t.Fatalf("unexpected persisted cacheEntry: %+v", entry)
		}
	})

	t.Run("expired entry (>1h) sends If-None-Match and refreshes LastCheck on 304 Not Modified", func(t *testing.T) {
		isolateCacheHome(t)

		twoHoursAgo := time.Now().Add(-2 * time.Hour)
		if err := writeCacheEntry(cacheEntry{
			LastCheck:     twoHoursAgo,
			LatestVersion: "1.0.1",
			ETag:          `W/"etag-v1.0.1"`,
			ReleaseURL:    "https://github.com/thexsa/peep/releases/tag/v1.0.1",
			LastFailed:    false,
		}); err != nil {
			t.Fatalf("writeCacheEntry: %v", err)
		}

		if !ShouldCheck() {
			t.Fatal("expected ShouldCheck() == true when LastCheck is 2h old")
		}
		if _, ok := GetCachedResult(); ok {
			t.Fatal("expected GetCachedResult() == false when 1h checkInterval expired")
		}

		var gotIfNoneMatch atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotIfNoneMatch.Store(r.Header.Get("If-None-Match"))
			w.WriteHeader(http.StatusNotModified)
		}))
		defer srv.Close()
		githubAPIURL = srv.URL

		info, err := CheckForUpdateWithCache("1.0.0")
		if err != nil {
			t.Fatalf("CheckForUpdateWithCache on 304 failed: %v", err)
		}
		if got, _ := gotIfNoneMatch.Load().(string); got != `W/"etag-v1.0.1"` {
			t.Fatalf("If-None-Match header = %q, want %q", got, `W/"etag-v1.0.1"`)
		}
		if info.LatestVersion != "1.0.1" || !info.UpdateAvailable || info.ReleaseURL != "https://github.com/thexsa/peep/releases/tag/v1.0.1" || info.ETag != `W/"etag-v1.0.1"` {
			t.Fatalf("unexpected UpdateInfo after 304: %+v", info)
		}
		if ShouldCheck() {
			t.Fatal("expected ShouldCheck() == false after 304 refreshed LastCheck")
		}
		entry, err := readCache()
		if err != nil {
			t.Fatalf("readCache after 304: %v", err)
		}
		if !entry.LastCheck.After(twoHoursAgo) || entry.LastFailed {
			t.Fatalf("expected LastCheck refreshed and LastFailed==false, got %+v", entry)
		}
	})

	t.Run("503/403/transport failures set LastFailed and enforce 15m backoff while preserving prior ETag", func(t *testing.T) {
		isolateCacheHome(t)

		// Seed an expired valid entry so we also verify failure preserves prior LatestVersion/ETag/ReleaseURL.
		if err := writeCacheEntry(cacheEntry{
			LastCheck:     time.Now().Add(-2 * time.Hour),
			LatestVersion: "1.0.1",
			ETag:          `W/"etag-keep"`,
			ReleaseURL:    "https://github.com/thexsa/peep/releases/tag/v1.0.1",
			LastFailed:    false,
		}); err != nil {
			t.Fatalf("writeCacheEntry: %v", err)
		}

		statusCode := http.StatusServiceUnavailable
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(statusCode)
		}))
		githubAPIURL = srv.URL

		if _, err := CheckForUpdateWithCache("1.0.0"); err == nil {
			srv.Close()
			t.Fatal("expected error on HTTP 503")
		}

		entry, err := readCache()
		if err != nil {
			srv.Close()
			t.Fatalf("readCache after 503: %v", err)
		}
		if !entry.LastFailed || entry.LatestVersion != "1.0.1" || entry.ETag != `W/"etag-keep"` {
			srv.Close()
			t.Fatalf("expected LastFailed==true with preserved metadata, got %+v", entry)
		}
		if ShouldCheck() {
			srv.Close()
			t.Fatal("expected ShouldCheck() == false within 15m failure backoff window")
		}
		if ver, ok := GetCachedResult(); !ok || ver != "1.0.1" {
			srv.Close()
			t.Fatalf("expected GetCachedResult() to return preserved version during 15m backoff, got (%q, %v)", ver, ok)
		}

		// Also verify HTTP 403 rate-limit and transport failure (closed server) record LastFailed.
		statusCode = http.StatusForbidden
		if _, err := CheckForUpdateWithCache("1.0.0"); err == nil {
			srv.Close()
			t.Fatal("expected error on HTTP 403")
		}
		srv.Close()
		if _, err := CheckForUpdateWithCache("1.0.0"); err == nil {
			t.Fatal("expected error on closed server transport failure")
		}

		// Backdate LastCheck beyond 15m failureRetryInterval (e.g. 16m ago, still < 1h checkInterval) -> ShouldCheck() becomes true!
		entry, err = readCache()
		if err != nil {
			t.Fatalf("readCache after transport failure: %v", err)
		}
		entry.LastCheck = time.Now().Add(-16 * time.Minute)
		if err := writeCacheEntry(*entry); err != nil {
			t.Fatalf("writeCacheEntry(16m ago): %v", err)
		}
		if !ShouldCheck() {
			t.Fatal("expected ShouldCheck() == true once > 15m failureRetryInterval has elapsed")
		}
		if _, ok := GetCachedResult(); ok {
			t.Fatal("expected GetCachedResult() == false once > 15m failureRetryInterval has elapsed")
		}
	})
}
