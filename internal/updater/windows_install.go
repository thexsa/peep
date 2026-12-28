package updater

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	windowsInstallStateFile = "windows_install.json"
)

// WindowsInstallState records whether user-scope Windows PATH setup has been
// completed or whether the one-time first-run prompt was dismissed.
type WindowsInstallState struct {
	Installed         bool      `json:"installed"`
	InstallDir        string    `json:"install_dir,omitempty"`
	DismissedFirstRun bool      `json:"dismissed_first_run,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// DefaultWindowsInstallDir resolves the non-admin Windows installation folder,
// matching install.ps1 (%LOCALAPPDATA%\Programs\peep, or ~/.local/bin fallback).
func DefaultWindowsInstallDir() string {
	home, _ := os.UserHomeDir()
	return resolveWindowsInstallDir(
		os.Getenv("PEEP_INSTALL_DIR"),
		os.Getenv("LOCALAPPDATA"),
		home,
	)
}

func resolveWindowsInstallDir(overrideDir, localAppData, homeDir string) string {
	if d := strings.TrimSpace(overrideDir); d != "" {
		return filepath.Clean(d)
	}
	if lad := strings.TrimSpace(localAppData); lad != "" {
		return filepath.Join(lad, "Programs", "peep")
	}
	if h := strings.TrimSpace(homeDir); h != "" {
		return filepath.Join(h, ".local", "bin")
	}
	return filepath.Join(".", "peep")
}

// CurrentExecutablePath returns the resolved path of the running binary.
func CurrentExecutablePath() string {
	execPath, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(execPath); err == nil {
		return resolved
	}
	return execPath
}

// IsWindowsInstalled reports whether peep is already installed as peep.exe on
// the user's PATH (or in the standard user-scope install directory).
func IsWindowsInstalled() bool {
	if runtime.GOOS != "windows" {
		return true
	}
	execPath := CurrentExecutablePath()
	installDir := DefaultWindowsInstallDir()
	cacheDir, _ := CacheDir()
	return isWindowsInstalledWith(execPath, os.Getenv("PATH"), installDir, cacheDir)
}

func isWindowsInstalledWith(execPath, pathEnv, installDir, cacheDir string) bool {
	base := winPathBase(execPath)
	dirs := splitWindowsPathEnv(pathEnv)

	hasPeepOnPath := false
	installDirOnPath := false
	for _, dir := range dirs {
		if sameWinPath(dir, installDir) {
			installDirOnPath = true
		}
		candidate := filepath.Join(dir, "peep.exe")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			hasPeepOnPath = true
		}
	}

	if strings.EqualFold(base, "peep.exe") && hasPeepOnPath {
		return true
	}

	defaultExe := filepath.Join(installDir, "peep.exe")
	if info, err := os.Stat(defaultExe); err == nil && !info.IsDir() && installDirOnPath {
		return true
	}

	if cacheDir != "" {
		if st, err := readWindowsInstallStateFromDir(cacheDir); err == nil && st.Installed {
			checkDir := st.InstallDir
			if strings.TrimSpace(checkDir) == "" {
				checkDir = installDir
			}
			installedExe := filepath.Join(checkDir, "peep.exe")
			if info, statErr := os.Stat(installedExe); statErr == nil && !info.IsDir() {
				return true
			}
		}
	}

	return false
}

// ShouldOfferFirstRunWindowsInstall returns true on Windows when peep is a
// release binary that has not yet been installed onto the user's PATH and the
// user has not previously dismissed the one-time first-run setup prompt.
func ShouldOfferFirstRunWindowsInstall(currentVersion string) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	cacheDir, _ := CacheDir()
	return shouldOfferFirstRunWith(
		currentVersion,
		os.Getenv("PEEP_NO_INSTALL_PROMPT"),
		CurrentExecutablePath(),
		os.Getenv("PATH"),
		DefaultWindowsInstallDir(),
		cacheDir,
	)
}

func shouldOfferFirstRunWith(currentVersion, noPromptEnv, execPath, pathEnv, installDir, cacheDir string) bool {
	if currentVersion == "" || currentVersion == "dev" {
		return false
	}
	if strings.TrimSpace(noPromptEnv) != "" {
		return false
	}
	if isWindowsInstalledWith(execPath, pathEnv, installDir, cacheDir) {
		return false
	}
	if cacheDir != "" {
		if st, err := readWindowsInstallStateFromDir(cacheDir); err == nil && st.DismissedFirstRun {
			return false
		}
	}
	return true
}

// DismissWindowsInstallPrompt records that the user declined the one-time
// first-run Windows setup prompt so normal commands will not ask again.
func DismissWindowsInstallPrompt() error {
	dir, err := CacheDir()
	if err != nil {
		return err
	}
	return dismissWindowsInstallPromptInDir(dir)
}

func dismissWindowsInstallPromptInDir(cacheDir string) error {
	st, _ := readWindowsInstallStateFromDir(cacheDir)
	if st == nil {
		st = &WindowsInstallState{}
	}
	st.DismissedFirstRun = true
	st.UpdatedAt = time.Now()
	return writeWindowsInstallStateToDir(cacheDir, st)
}

// MarkWindowsInstalled records that Windows user-scope setup completed.
func MarkWindowsInstalled(installDir string) error {
	dir, err := CacheDir()
	if err != nil {
		return err
	}
	return markWindowsInstalledInDir(dir, installDir)
}

func markWindowsInstalledInDir(cacheDir, installDir string) error {
	st, _ := readWindowsInstallStateFromDir(cacheDir)
	if st == nil {
		st = &WindowsInstallState{}
	}
	st.Installed = true
	st.InstallDir = installDir
	st.UpdatedAt = time.Now()
	return writeWindowsInstallStateToDir(cacheDir, st)
}

func readWindowsInstallStateFromDir(cacheDir string) (*WindowsInstallState, error) {
	path := filepath.Join(cacheDir, windowsInstallStateFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st WindowsInstallState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func writeWindowsInstallStateToDir(cacheDir string, st *WindowsInstallState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(cacheDir, windowsInstallStateFile)
	return writeFileAtomic(path, data, 0600)
}

// RunWindowsInstall performs non-admin Windows user-scope installation directly
// in pure Go (verifying SHA-256 against checksums-sha256.txt when downloading a
// release binary or reusing a verified local executable, without fetching or
// piping any mutable remote script into PowerShell Invoke-Expression).
func RunWindowsInstall(targetVersion, sourceExecPath string, allowReuseSourceExe bool, out io.Writer) (string, error) {
	if runtime.GOOS != "windows" {
		return "", fmt.Errorf("Windows installer is only supported on Windows")
	}
	if out == nil {
		out = os.Stdout
	}

	installDir := DefaultWindowsInstallDir()
	execPath := strings.TrimSpace(sourceExecPath)
	if execPath == "" {
		execPath = CurrentExecutablePath()
	}
	normVer := NormalizeVersion(targetVersion)

	if err := installWindowsUserLocal(execPath, installDir, normVer, allowReuseSourceExe, out); err != nil {
		return "", err
	}
	_ = MarkWindowsInstalled(installDir)
	return installDir, nil
}

func windowsSystemRoot() string {
	if sysRoot := strings.TrimSpace(os.Getenv("SystemRoot")); sysRoot != "" {
		return sysRoot
	}
	if winDir := strings.TrimSpace(os.Getenv("WINDIR")); winDir != "" {
		return winDir
	}
	return ""
}

func findPowerShellExecutable() string {
	if sysRoot := windowsSystemRoot(); sysRoot != "" {
		candidate := filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	if p, err := exec.LookPath("powershell.exe"); err == nil {
		return p
	}
	if p, err := exec.LookPath("pwsh.exe"); err == nil {
		return p
	}
	return ""
}

func findRegExecutable() string {
	if sysRoot := windowsSystemRoot(); sysRoot != "" {
		candidate := filepath.Join(sysRoot, "System32", "reg.exe")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	if p, err := exec.LookPath("reg.exe"); err == nil {
		return p
	}
	return "reg.exe"
}

func installWindowsUserLocal(execPath, installDir, normVer string, useCurrentExe bool, out io.Writer) error {
	if err := os.MkdirAll(installDir, 0755); err != nil {
		return fmt.Errorf("cannot create user install directory %q: %w", installDir, err)
	}

	destExe := filepath.Join(installDir, "peep.exe")
	tmpFile, err := os.CreateTemp(installDir, "peep-install-*.tmp")
	if err != nil {
		return fmt.Errorf("cannot write to user install directory %q: %w", installDir, err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		if _, statErr := os.Stat(tmpPath); statErr == nil {
			_ = os.Remove(tmpPath)
		}
	}()

	if !useCurrentExe && normVer != "" && normVer != "dev" {
		assetName := binaryAssetName()
		expectedSHA256, shaErr := FetchExpectedSHA256(normVer, assetName)
		if shaErr != nil {
			tmpFile.Close()
			return fmt.Errorf("cannot verify release integrity: %w", shaErr)
		}
		downloadURL, urlErr := findAssetURL(normVer, assetName)
		if urlErr != nil {
			tmpFile.Close()
			return urlErr
		}
		verifiedHash, dlErr := downloadAndVerifyBinary(downloadURL, expectedSHA256, assetName, tmpFile)
		if dlErr != nil {
			tmpFile.Close()
			return dlErr
		}
		if err := tmpFile.Close(); err != nil {
			return fmt.Errorf("failed to finalize binary: %w", err)
		}
		fmt.Fprintf(out, "[OK] SHA-256 checksum verified (%s)\n", verifiedHash)
	} else {
		if execPath == "" {
			tmpFile.Close()
			return fmt.Errorf("cannot locate current executable to copy")
		}
		src, openErr := os.Open(execPath)
		if openErr != nil {
			tmpFile.Close()
			return fmt.Errorf("cannot read current executable: %w", openErr)
		}
		copied, copyErr := io.Copy(tmpFile, io.LimitReader(src, maxBinaryDownloadBytes+1))
		src.Close()
		closeErr := tmpFile.Close()
		if copyErr != nil {
			return fmt.Errorf("failed to copy executable: %w", copyErr)
		}
		if copied > maxBinaryDownloadBytes {
			return fmt.Errorf("local executable exceeded %d MB safety limit", maxBinaryDownloadBytes/(1024*1024))
		}
		if closeErr != nil {
			return fmt.Errorf("failed to finalize executable: %w", closeErr)
		}
	}

	_ = os.Chmod(tmpPath, 0755)

	oldExe := destExe + ".old"
	_ = os.Remove(oldExe)
	hadExisting := false
	if _, err := os.Stat(destExe); err == nil {
		if renErr := os.Rename(destExe, oldExe); renErr != nil {
			return fmt.Errorf("cannot replace existing %q: %w", destExe, renErr)
		}
		hadExisting = true
	}
	if err := os.Rename(tmpPath, destExe); err != nil {
		if hadExisting {
			_ = os.Rename(oldExe, destExe)
		}
		return fmt.Errorf("cannot install %q: %w", destExe, err)
	}
	if hadExisting {
		_ = os.Remove(oldExe)
	}

	// Best-effort removal of Mark-of-the-Web NTFS Alternate Data Stream.
	_ = os.Remove(destExe + ":Zone.Identifier")

	fmt.Fprintf(out, "[OK] Installed peep.exe to %s\n", destExe)

	skipPath := strings.EqualFold(os.Getenv("PEEP_NO_PATH"), "1") ||
		strings.EqualFold(os.Getenv("PEEP_NO_PATH"), "true")
	if !skipPath {
		if err := ensureWindowsUserPath(installDir); err != nil {
			fmt.Fprintf(out, "[WARN] Could not persist user PATH automatically: %s\n", err)
			fmt.Fprintf(out, "  Add '%s' to your Windows User PATH manually.\n", installDir)
		} else {
			fmt.Fprintf(out, "[OK] Added '%s' to your Windows user PATH\n", installDir)
		}
	}

	return nil
}

// windowsUserPathPSCommand updates HKCU\Environment\Path via .NET Registry API
// with DoNotExpandEnvironmentNames and RegistryValueKind.ExpandString so existing
// REG_EXPAND_SZ entries (such as %USERPROFILE% or %LOCALAPPDATA%) are preserved.
const windowsUserPathPSCommand = `$target = $env:PEEP_TARGET_DIR.TrimEnd('\'); ` +
	`$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true); ` +
	`if ($null -eq $key) { $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment') }; ` +
	`try { ` +
	`$cur = $key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); ` +
	`$parts = @(); if (-not [string]::IsNullOrWhiteSpace($cur)) { $parts = @(($cur -split ';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) }; ` +
	`$exists = $false; foreach ($p in $parts) { ` +
	`$raw = $p.Trim().TrimEnd('\'); $exp = [Environment]::ExpandEnvironmentVariables($p).Trim().TrimEnd('\'); ` +
	`if ($raw.Equals($target, [StringComparison]::OrdinalIgnoreCase) -or $exp.Equals($target, [StringComparison]::OrdinalIgnoreCase)) { $exists = $true; break } ` +
	`}; ` +
	`if (-not $exists) { ` +
	`$next = if ($parts.Count -eq 0) { $env:PEEP_TARGET_DIR } else { ($parts + $env:PEEP_TARGET_DIR) -join ';' }; ` +
	`$key.SetValue('Path', $next, [Microsoft.Win32.RegistryValueKind]::ExpandString); ` +
	`try { $sig = '[DllImport("user32.dll", SetLastError=true, CharSet=CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);'; ` +
	`$w32 = Add-Type -MemberDefinition $sig -Name 'PeepEnvBroadcast' -Namespace 'Win32' -PassThru -ErrorAction Stop; ` +
	`$r = [UIntPtr]::Zero; [void]$w32::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, 'Environment', 2, 1000, [ref]$r) } catch {} ` +
	`} ` +
	`} finally { $key.Dispose() }`

func ensureWindowsUserPath(installDir string) error {
	if psExe := findPowerShellExecutable(); psExe != "" {
		cmd := execCommand(psExe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", windowsUserPathPSCommand)
		cmd.Env = append(append([]string{}, os.Environ()...), "PEEP_TARGET_DIR="+installDir)
		if err := cmd.Run(); err == nil {
			return nil
		}
	}

	regExe := findRegExecutable()
	var existing string
	outBytes, err := execCommand(regExe, "query", `HKCU\Environment`, "/v", "Path").Output()
	if err == nil {
		existing = parseRegQueryPathOutput(string(outBytes))
	}
	merged, changed := mergeUserPathValue(existing, installDir)
	if !changed {
		return nil
	}
	addCmd := execCommand(regExe, "add", `HKCU\Environment`, "/v", "Path", "/t", "REG_EXPAND_SZ", "/d", merged, "/f")
	if out, addErr := addCmd.CombinedOutput(); addErr != nil {
		return fmt.Errorf("%w (%s)", addErr, strings.TrimSpace(string(out)))
	}
	return nil
}

func parseRegQueryPathOutput(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		upper := strings.ToUpper(trimmed)
		if !strings.HasPrefix(upper, "PATH ") && !strings.HasPrefix(upper, "PATH\t") {
			continue
		}
		for _, regType := range []string{"REG_EXPAND_SZ", "REG_SZ"} {
			if idx := strings.Index(upper, regType); idx != -1 {
				return strings.TrimSpace(trimmed[idx+len(regType):])
			}
		}
	}
	return ""
}

func mergeUserPathValue(existingPath, installDir string) (string, bool) {
	dirs := splitWindowsPathEnv(existingPath)
	for _, d := range dirs {
		if sameWinPath(d, installDir) {
			return existingPath, false
		}
	}
	cleanExisting := strings.TrimRight(strings.TrimSpace(existingPath), "; ")
	if cleanExisting == "" {
		return installDir, true
	}
	return cleanExisting + ";" + installDir, true
}

func splitWindowsPathEnv(pathEnv string) []string {
	var out []string
	for _, part := range strings.Split(pathEnv, ";") {
		cleaned := strings.Trim(strings.TrimSpace(part), `"`)
		if cleaned == "" || cleaned == "." || cleaned == `.\` || cleaned == "./" {
			continue
		}
		out = append(out, cleaned)
	}
	return out
}

func winPathBase(p string) string {
	normalized := strings.ReplaceAll(strings.Trim(strings.TrimSpace(p), `"`), `\`, `/`)
	normalized = strings.TrimRight(normalized, "/")
	if idx := strings.LastIndexByte(normalized, '/'); idx != -1 {
		return normalized[idx+1:]
	}
	return normalized
}

func sameWinPath(a, b string) bool {
	na := normalizeWinPathForCompare(a)
	nb := normalizeWinPathForCompare(b)
	return na != "" && strings.EqualFold(na, nb)
}

func normalizeWinPathForCompare(p string) string {
	s := strings.ReplaceAll(strings.Trim(strings.TrimSpace(p), `"`), `\`, `/`)
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	if len(s) > 3 || (len(s) > 1 && s[1] != ':') {
		s = strings.TrimRight(s, "/")
	}
	return s
}
