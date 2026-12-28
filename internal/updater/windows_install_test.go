package updater

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveWindowsInstallDir(t *testing.T) {
	t.Run("honors explicit PEEP_INSTALL_DIR override", func(t *testing.T) {
		got := resolveWindowsInstallDir(`  /custom/peep/bin  `, `/localappdata`, `/home/user`)
		if got != filepath.Clean("/custom/peep/bin") {
			t.Fatalf("resolveWindowsInstallDir override = %q", got)
		}
	})

	t.Run("uses LOCALAPPDATA Programs peep when set", func(t *testing.T) {
		base := t.TempDir()
		got := resolveWindowsInstallDir("", base, "/home/user")
		want := filepath.Join(base, "Programs", "peep")
		if got != want {
			t.Fatalf("resolveWindowsInstallDir(LOCALAPPDATA) = %q, want %q", got, want)
		}
	})

	t.Run("falls back to ~/.local/bin when LOCALAPPDATA empty", func(t *testing.T) {
		home := t.TempDir()
		got := resolveWindowsInstallDir("", "", home)
		want := filepath.Join(home, ".local", "bin")
		if got != want {
			t.Fatalf("resolveWindowsInstallDir(home) = %q, want %q", got, want)
		}
	})
}

func TestIsWindowsInstalledWith_Scenarios(t *testing.T) {
	t.Run("standalone peep-windows-amd64.exe in Downloads is NOT installed", func(t *testing.T) {
		downloadsDir := t.TempDir()
		installDir := filepath.Join(t.TempDir(), "Programs", "peep")
		cacheDir := t.TempDir()
		otherPathDir := t.TempDir()

		dlExe := filepath.Join(downloadsDir, "peep-windows-amd64.exe")
		_ = os.WriteFile(dlExe, []byte("exe"), 0755)

		if isWindowsInstalledWith(dlExe, otherPathDir, installDir, cacheDir) {
			t.Fatal("expected standalone peep-windows-amd64.exe in Downloads to report NOT installed")
		}
	})

	t.Run("renamed peep.exe in Downloads (not on PATH, even with dot in PATH) is NOT installed", func(t *testing.T) {
		downloadsDir := t.TempDir()
		installDir := filepath.Join(t.TempDir(), "Programs", "peep")
		cacheDir := t.TempDir()
		otherPathDir := t.TempDir()

		dlExe := filepath.Join(downloadsDir, "peep.exe")
		_ = os.WriteFile(dlExe, []byte("exe"), 0755)

		pathEnv := ".;" + `.\;` + otherPathDir
		if isWindowsInstalledWith(dlExe, pathEnv, installDir, cacheDir) {
			t.Fatal("expected peep.exe outside PATH (with '.' in PATH) to report NOT installed")
		}
	})

	t.Run("peep-windows-amd64.exe inside a PATH folder is STILL NOT installed as peep.exe", func(t *testing.T) {
		toolsDir := t.TempDir()
		installDir := filepath.Join(t.TempDir(), "Programs", "peep")
		cacheDir := t.TempDir()

		fullNamedExe := filepath.Join(toolsDir, "peep-windows-amd64.exe")
		_ = os.WriteFile(fullNamedExe, []byte("exe"), 0755)

		if isWindowsInstalledWith(fullNamedExe, toolsDir, installDir, cacheDir) {
			t.Fatal("expected peep-windows-amd64.exe (without peep.exe) to report NOT installed")
		}
	})

	t.Run("peep.exe inside a PATH directory (install.ps1, Scoop, Winget, custom dir) IS installed", func(t *testing.T) {
		toolsDir := t.TempDir()
		installDir := filepath.Join(t.TempDir(), "Programs", "peep")
		cacheDir := t.TempDir()

		installedExe := filepath.Join(toolsDir, "peep.exe")
		_ = os.WriteFile(installedExe, []byte("exe"), 0755)

		quotedPathEnv := `"` + toolsDir + `";/usr/bin`
		if !isWindowsInstalledWith(installedExe, quotedPathEnv, installDir, cacheDir) {
			t.Fatal("expected peep.exe on PATH to report installed")
		}
	})

	t.Run("same-terminal session after setup reports installed until peep.exe is removed", func(t *testing.T) {
		downloadsDir := t.TempDir()
		installDir := filepath.Join(t.TempDir(), "Programs", "peep")
		cacheDir := t.TempDir()
		_ = os.MkdirAll(installDir, 0755)

		dlExe := filepath.Join(downloadsDir, "peep-windows-amd64.exe")
		destExe := filepath.Join(installDir, "peep.exe")
		_ = os.WriteFile(dlExe, []byte("exe"), 0755)
		_ = os.WriteFile(destExe, []byte("exe"), 0755)

		if err := markWindowsInstalledInDir(cacheDir, installDir); err != nil {
			t.Fatalf("markWindowsInstalledInDir error: %v", err)
		}

		// Even before the current cmd.exe refreshes %PATH%, state + existing destExe reports installed.
		if !isWindowsInstalledWith(dlExe, "", installDir, cacheDir) {
			t.Fatal("expected state + existing peep.exe to report installed in same session")
		}

		// If the user deletes peep.exe manually, it self-heals back to not installed.
		_ = os.Remove(destExe)
		if isWindowsInstalledWith(dlExe, "", installDir, cacheDir) {
			t.Fatal("expected deleting peep.exe to reset installed check to false")
		}
	})
}

func TestShouldOfferFirstRunWith_DismissalAndUpdateSeparation(t *testing.T) {
	downloadsDir := t.TempDir()
	installDir := filepath.Join(t.TempDir(), "Programs", "peep")
	cacheDir := t.TempDir()
	dlExe := filepath.Join(downloadsDir, "peep-windows-amd64.exe")
	_ = os.WriteFile(dlExe, []byte("exe"), 0755)

	// 1. Dev builds and empty versions never prompt on normal runs.
	if shouldOfferFirstRunWith("dev", "", dlExe, "", installDir, cacheDir) {
		t.Fatal("expected dev build to skip first-run prompt")
	}
	if shouldOfferFirstRunWith("", "", dlExe, "", installDir, cacheDir) {
		t.Fatal("expected empty version to skip first-run prompt")
	}

	// 2. PEEP_NO_INSTALL_PROMPT suppresses first-run prompt.
	if shouldOfferFirstRunWith("0.8.1", "1", dlExe, "", installDir, cacheDir) {
		t.Fatal("expected PEEP_NO_INSTALL_PROMPT=1 to skip first-run prompt")
	}

	// 3. Fresh standalone release binary (e.g. first run after updating from v0.7.0) SHOULD prompt.
	if !shouldOfferFirstRunWith("0.8.1", "", dlExe, "", installDir, cacheDir) {
		t.Fatal("expected first run of un-installed release binary to offer setup")
	}

	// 4. Declining first-run suppresses future normal runs, while isWindowsInstalledWith
	// stays false so `peep update` going forward can still offer setup.
	if err := dismissWindowsInstallPromptInDir(cacheDir); err != nil {
		t.Fatalf("dismissWindowsInstallPromptInDir error: %v", err)
	}
	if shouldOfferFirstRunWith("0.8.1", "", dlExe, "", installDir, cacheDir) {
		t.Fatal("expected dismissed first-run state to suppress subsequent normal-run prompts")
	}
	if isWindowsInstalledWith(dlExe, "", installDir, cacheDir) {
		t.Fatal("expected isWindowsInstalledWith to remain false after dismissal so peep update still offers setup")
	}
}

func TestMergeUserPathValueAndRegOutput(t *testing.T) {
	rawReg := "\r\nHKEY_CURRENT_USER\\Environment\r\n    Path    REG_EXPAND_SZ    %USERPROFILE%\\AppData\\Local\\Microsoft\\WindowsApps;C:\\Tools\r\n\r\n"
	got := parseRegQueryPathOutput(rawReg)
	want := `%USERPROFILE%\AppData\Local\Microsoft\WindowsApps;C:\Tools`
	if got != want {
		t.Fatalf("parseRegQueryPathOutput = %q, want %q", got, want)
	}

	// Appends when absent, preserving unexpanded %USERPROFILE%.
	merged, changed := mergeUserPathValue(got, `C:\Users\alice\AppData\Local\Programs\peep`)
	if !changed {
		t.Fatal("expected mergeUserPathValue to report changed=true when dir is absent")
	}
	if !strings.HasPrefix(merged, want+";") {
		t.Fatalf("unexpected merged PATH: %q", merged)
	}

	// Case-insensitive + trailing backslash deduplication.
	_, changedAgain := mergeUserPathValue(merged, `c:\users\alice\appdata\local\programs\peep\`)
	if changedAgain {
		t.Fatal("expected duplicate directory (different case + trailing backslash) not to be re-added")
	}

	// Empty existing User PATH.
	fresh, freshChanged := mergeUserPathValue("", `C:\Users\alice\AppData\Local\Programs\peep`)
	if !freshChanged || fresh != `C:\Users\alice\AppData\Local\Programs\peep` {
		t.Fatalf("unexpected merge for empty User PATH: %q (changed=%v)", fresh, freshChanged)
	}
}

func TestInstallWindowsUserLocal_CopiesBinary(t *testing.T) {
	t.Setenv("PEEP_NO_PATH", "1")
	srcDir := t.TempDir()
	installDir := filepath.Join(t.TempDir(), "Programs", "peep")

	srcExe := filepath.Join(srcDir, "peep-windows-amd64.exe")
	payload := []byte("simulated-peep-windows-binary")
	if err := os.WriteFile(srcExe, payload, 0755); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	var out bytes.Buffer
	if err := installWindowsUserLocal(srcExe, installDir, "0.8.1", true, &out); err != nil {
		t.Fatalf("installWindowsUserLocal error: %v", err)
	}

	destExe := filepath.Join(installDir, "peep.exe")
	gotBytes, err := os.ReadFile(destExe)
	if err != nil {
		t.Fatalf("expected %s to exist: %v", destExe, err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("installed binary content mismatch: got %q, want %q", gotBytes, payload)
	}
	if !strings.Contains(out.String(), "[OK] Installed peep.exe") {
		t.Fatalf("expected [OK] confirmation in output, got: %s", out.String())
	}
}

func TestUpdateViaGitHubAndWindowsDownload_SHA256Verification(t *testing.T) {
	origBase := releaseBaseURL
	defer func() { releaseBaseURL = origBase }()

	asset := binaryAssetName()
	goodPayload := []byte("verified-release-binary-v0.8.2")
	sum := sha256.Sum256(goodPayload)
	goodHash := hex.EncodeToString(sum[:])

	var serveTampered bool
	var hideChecksums bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0.8.2/checksums-sha256.txt":
			if hideChecksums {
				http.NotFound(w, r)
				return
			}
			// Include another similarly named asset first to test exact filename column matching!
			fmt.Fprintf(w, "0000000000000000000000000000000000000000000000000000000000000000  %s.sig\n", asset)
			fmt.Fprintf(w, "%s  %s\n", goodHash, asset)
		case "/v0.8.2/" + asset:
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			if serveTampered {
				_, _ = w.Write([]byte("TAMPERED-MALICIOUS-BINARY"))
				return
			}
			_, _ = w.Write(goodPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	releaseBaseURL = srv.URL

	t.Run("valid SHA-256 checksum updates binary atomically", func(t *testing.T) {
		targetExe := filepath.Join(t.TempDir(), "peep")
		if err := os.WriteFile(targetExe, []byte("old-binary"), 0755); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		info := &UpdateInfo{
			CurrentVersion:  "0.8.1",
			LatestVersion:   "0.8.2",
			UpdateAvailable: true,
			InstallMethod:   InstallGitHubBinary,
		}
		if err := updateViaGitHubToPath(info, targetExe); err != nil {
			t.Fatalf("updateViaGitHubToPath failed: %v", err)
		}
		got, err := os.ReadFile(targetExe)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if !bytes.Equal(got, goodPayload) {
			t.Fatalf("updated binary mismatch: got %q, want %q", got, goodPayload)
		}
	})

	t.Run("tampered binary fails closed without overwriting existing binary", func(t *testing.T) {
		serveTampered = true
		defer func() { serveTampered = false }()

		targetExe := filepath.Join(t.TempDir(), "peep")
		origBytes := []byte("safe-existing-binary")
		_ = os.WriteFile(targetExe, origBytes, 0755)

		info := &UpdateInfo{LatestVersion: "0.8.2", InstallMethod: InstallGitHubBinary}
		err := updateViaGitHubToPath(info, targetExe)
		if err == nil || !strings.Contains(err.Error(), "SHA-256 checksum mismatch") {
			t.Fatalf("expected SHA-256 checksum mismatch error, got %v", err)
		}
		got, _ := os.ReadFile(targetExe)
		if !bytes.Equal(got, origBytes) {
			t.Fatal("existing binary was modified despite checksum mismatch!")
		}
	})

	t.Run("missing checksums-sha256.txt fails closed", func(t *testing.T) {
		hideChecksums = true
		defer func() { hideChecksums = false }()

		targetExe := filepath.Join(t.TempDir(), "peep")
		_ = os.WriteFile(targetExe, []byte("safe"), 0755)

		info := &UpdateInfo{LatestVersion: "0.8.2", InstallMethod: InstallGitHubBinary}
		err := updateViaGitHubToPath(info, targetExe)
		if err == nil || !strings.Contains(err.Error(), "cannot verify release integrity") {
			t.Fatalf("expected release integrity error when checksums missing, got %v", err)
		}
	})

	t.Run("installWindowsUserLocal download mode verifies SHA-256", func(t *testing.T) {
		t.Setenv("PEEP_NO_PATH", "1")
		installDir := filepath.Join(t.TempDir(), "Programs", "peep")
		var out bytes.Buffer
		if err := installWindowsUserLocal("", installDir, "0.8.2", false, &out); err != nil {
			t.Fatalf("installWindowsUserLocal download failed: %v", err)
		}
		if !strings.Contains(out.String(), "[OK] SHA-256 checksum verified") {
			t.Errorf("expected SHA-256 confirmation in output, got %q", out.String())
		}
		got, err := os.ReadFile(filepath.Join(installDir, "peep.exe"))
		if err != nil || !bytes.Equal(got, goodPayload) {
			t.Fatalf("installed peep.exe mismatch: err=%v got=%q", err, got)
		}
	})
}

func TestIsNewer_SemVerPreReleaseAndNumericOrder(t *testing.T) {
	cases := []struct {
		current string
		latest  string
		want    bool
	}{
		{"0.8.0", "0.8.1", true},
		{"v0.8.1", "v0.8.1", false},
		{"0.8.2", "0.8.10", true},
		{"0.9.0", "0.8.9", false},
		{"0.9.0", "0.9.0-beta.1", false}, // stable must NEVER downgrade to pre-release
		{"0.9.0-rc.1", "0.9.0", true},    // pre-release MUST upgrade to stable
		{"0.9.0-alpha.1", "0.9.0-beta.1", true},
		{"0.9.0-beta.2", "0.9.0-beta.10", true},
		{"0.9.0-beta.10", "0.9.0-beta.2", false},
		{"dev", "0.9.0", false},
		{"0.9.0", "dev", false},
		{"0.9.0", "99.0.0/../../evil", false},
		{"0.9.0", "--help", false},
		{"a1b2c3d", "0.10.0", false},
		{"1670842", "0.10.0", false},
		{"nightly", "1.0.0", false},
		{"1.0", "1.0.1", false},
		{"0.9.0-", "0.9.0", false},
		{"0.9.0-../../evil", "0.9.0", false},
		{"1.0.0+build.42", "1.0.0", false},
		{"1.0.0+build.42", "1.0.1", true},
	}
	for _, tc := range cases {
		if got := IsNewer(tc.current, tc.latest); got != tc.want {
			t.Errorf("IsNewer(%q, %q) = %v, want %v", tc.current, tc.latest, got, tc.want)
		}
	}
}

func TestIsValidSemVer_StrictValidation(t *testing.T) {
	valid := []string{"0.8.1", "v1.0.0", "1.2.3-beta.1", "v2.0.0-rc.1"}
	for _, v := range valid {
		if !IsValidSemVer(v) {
			t.Errorf("IsValidSemVer(%q) = false, want true", v)
		}
	}

	invalid := []string{
		"",
		"dev",
		"1.0",
		"v99.0.0/../../x",
		"1.0.0?foo=bar",
		"1.0.0#frag",
		"--help",
		"-v",
		"1.0.0+meta",
		"1.0.0 ",
		"1.0.0\n2.0.0",
	}
	for _, v := range invalid {
		if IsValidSemVer(v) {
			t.Errorf("IsValidSemVer(%q) = true, want false", v)
		}
	}
}

func TestUpdater_RejectsInvalidSemVerAndHTTPDowngradeRedirects(t *testing.T) {
	origAPI := githubAPIURL
	origBase := releaseBaseURL
	defer func() {
		githubAPIURL = origAPI
		releaseBaseURL = origBase
	}()

	t.Run("CheckForUpdate rejects path-traversal tag_name", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tag_name":"v99.0.0/../../evil","html_url":"https://github.com/thexsa/peep/releases"}`))
		}))
		defer srv.Close()
		githubAPIURL = srv.URL

		if _, err := CheckForUpdate("1.0.0"); err == nil || !strings.Contains(err.Error(), "invalid release version") {
			t.Fatalf("expected invalid release version error, got %v", err)
		}
	})

	t.Run("FetchExpectedSHA256, findAssetURL, and updateViaGitHubToPath reject invalid SemVer", func(t *testing.T) {
		bad := "99.0.0/../../evil"
		if _, err := FetchExpectedSHA256(bad, "peep-linux-amd64"); err == nil || !strings.Contains(err.Error(), "invalid release version") {
			t.Fatalf("FetchExpectedSHA256(%q) err = %v", bad, err)
		}
		if _, err := findAssetURL(bad, "peep-linux-amd64"); err == nil || !strings.Contains(err.Error(), "invalid release version") {
			t.Fatalf("findAssetURL(%q) err = %v", bad, err)
		}
		if err := updateViaGitHubToPath(&UpdateInfo{LatestVersion: bad}, filepath.Join(t.TempDir(), "peep")); err == nil || !strings.Contains(err.Error(), "invalid release version") {
			t.Fatalf("updateViaGitHubToPath(%q) err = %v", bad, err)
		}
	})

	t.Run("all 4 updater HTTP clients refuse non-HTTPS redirects", func(t *testing.T) {
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"tag_name":"v1.0.1"}`))
		}))
		defer dest.Close()

		redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, dest.URL+"/downgraded", http.StatusFound)
		}))
		defer redir.Close()

		githubAPIURL = redir.URL
		releaseBaseURL = redir.URL

		if _, err := CheckForUpdate("1.0.0"); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
			t.Errorf("CheckForUpdate should refuse HTTP redirect, got %v", err)
		}
		if _, err := FetchExpectedSHA256("1.0.1", "peep-linux-amd64"); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
			t.Errorf("FetchExpectedSHA256 should refuse HTTP redirect, got %v", err)
		}
		if _, err := findAssetURL("1.0.1", "peep-linux-amd64"); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
			t.Errorf("findAssetURL should refuse HTTP redirect, got %v", err)
		}
		var dst bytes.Buffer
		if _, err := downloadAndVerifyBinary(redir.URL+"/bin", strings.Repeat("a", 64), "peep-linux-amd64", &dst); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
			t.Errorf("downloadAndVerifyBinary should refuse HTTP redirect, got %v", err)
		}
	})
}

func TestPinnedWindowsSystemBinariesAndPathRegExpandSZ(t *testing.T) {
	t.Run("pins SystemRoot powershell.exe and reg.exe before PATH lookup", func(t *testing.T) {
		fakeSysRoot := t.TempDir()
		fakePathDir := t.TempDir()

		pinnedPS := filepath.Join(fakeSysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		pinnedReg := filepath.Join(fakeSysRoot, "System32", "reg.exe")
		if err := os.MkdirAll(filepath.Dir(pinnedPS), 0755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(pinnedPS, []byte("pinned-ps"), 0755); err != nil {
			t.Fatalf("WriteFile(pinnedPS): %v", err)
		}
		if err := os.WriteFile(pinnedReg, []byte("pinned-reg"), 0755); err != nil {
			t.Fatalf("WriteFile(pinnedReg): %v", err)
		}

		// Place untrusted decoys earlier on PATH.
		decoyPS := filepath.Join(fakePathDir, "powershell.exe")
		decoyReg := filepath.Join(fakePathDir, "reg.exe")
		_ = os.WriteFile(decoyPS, []byte("evil-ps"), 0755)
		_ = os.WriteFile(decoyReg, []byte("evil-reg"), 0755)

		t.Setenv("SystemRoot", fakeSysRoot)
		t.Setenv("PATH", fakePathDir)

		if got := findPowerShellExecutable(); got != pinnedPS {
			t.Errorf("findPowerShellExecutable() = %q, want pinned %q", got, pinnedPS)
		}
		if got := findRegExecutable(); got != pinnedReg {
			t.Errorf("findRegExecutable() = %q, want pinned %q", got, pinnedReg)
		}
	})

	t.Run("PowerShell user PATH snippet preserves REG_EXPAND_SZ and wraps Where-Object in array subexpression", func(t *testing.T) {
		for _, want := range []string{
			"DoNotExpandEnvironmentNames",
			"RegistryValueKind]::ExpandString",
			"OpenSubKey('Environment', $true)",
			"$parts = @(($cur -split ';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })",
		} {
			if !strings.Contains(windowsUserPathPSCommand, want) {
				t.Errorf("windowsUserPathPSCommand missing %q", want)
			}
		}
		if strings.Contains(windowsUserPathPSCommand, "$parts = ($cur -split ';') | Where-Object") {
			t.Error("windowsUserPathPSCommand must wrap Where-Object pipeline in @(...) so 1-entry user Path does not unwrap to a scalar string")
		}
		if strings.Contains(windowsUserPathPSCommand, "SetEnvironmentVariable") {
			t.Error("windowsUserPathPSCommand must not use [Environment]::SetEnvironmentVariable (flattens REG_EXPAND_SZ)")
		}
	})

	t.Run("installWindowsUserLocal replaces existing peep.exe cleanly via .old swap", func(t *testing.T) {
		t.Setenv("PEEP_NO_PATH", "1")
		srcDir := t.TempDir()
		installDir := filepath.Join(t.TempDir(), "Programs", "peep")
		if err := os.MkdirAll(installDir, 0755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}

		destExe := filepath.Join(installDir, "peep.exe")
		if err := os.WriteFile(destExe, []byte("old-version-bytes"), 0755); err != nil {
			t.Fatalf("WriteFile(destExe): %v", err)
		}

		srcExe := filepath.Join(srcDir, "peep-new.exe")
		newPayload := []byte("new-version-bytes")
		if err := os.WriteFile(srcExe, newPayload, 0755); err != nil {
			t.Fatalf("WriteFile(srcExe): %v", err)
		}

		var out bytes.Buffer
		if err := installWindowsUserLocal(srcExe, installDir, "1.0.0", true, &out); err != nil {
			t.Fatalf("installWindowsUserLocal error: %v", err)
		}

		got, err := os.ReadFile(destExe)
		if err != nil || !bytes.Equal(got, newPayload) {
			t.Fatalf("destExe mismatch after upgrade: err=%v got=%q", err, got)
		}
		if _, err := os.Stat(destExe + ".old"); !os.IsNotExist(err) {
			t.Fatalf("expected peep.exe.old to be removed after successful swap, err=%v", err)
		}
	})
}
