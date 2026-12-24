package cli

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/thexsa/peep/internal/ui"
)

var flagCompletionInstall bool

var completionCmd = &cobra.Command{
	Use:   "completion [bash|zsh|fish|powershell]",
	Short: "Generate or install shell autocompletion",
	Long: `Generate or install shell autocompletion for peep.

Auto-install (recommended -- detects your shell and sets everything up):
  peep completion --install

Or generate a completion script for a specific shell:
  peep completion bash
  peep completion zsh
  peep completion fish
  peep completion powershell

The --install flag:
  - Detects your current shell automatically (including PowerShell, Git Bash, zsh, bash, fish)
  - Writes the completion script to ~/.peep/completions/ (or your PowerShell $PROFILE)
  - Appends the necessary source line to your shell's rc file
  - NEVER overwrites -- only appends if not already present
  - Supports zsh, bash, fish, and PowerShell`,
	Args:                  cobra.MaximumNArgs(1),
	DisableFlagsInUseLine: true,
	ValidArgs:             []string{"bash", "zsh", "fish", "powershell"},
	RunE: func(cmd *cobra.Command, args []string) error {
		if showExamples(cmd.Name()) {
			return nil
		}

		if flagPlainText {
			ui.EnablePlainText()
		}

		if flagCompletionInstall {
			// If a specific shell was given, use it; otherwise auto-detect
			if len(args) == 1 {
				return installForShell(args[0])
			}
			return runCompletionInstall()
		}

		if len(args) == 0 {
			return cmd.Help()
		}

		// Generate completion script to stdout (the default behavior)
		switch strings.ToLower(args[0]) {
		case "bash":
			return rootCmd.GenBashCompletionV2(os.Stdout, true)
		case "zsh":
			return rootCmd.GenZshCompletion(os.Stdout)
		case "fish":
			return rootCmd.GenFishCompletion(os.Stdout, true)
		case "powershell", "pwsh":
			return rootCmd.GenPowerShellCompletionWithDesc(os.Stdout)
		default:
			return fmt.Errorf("unsupported shell: %s (use bash, zsh, fish, or powershell)", args[0])
		}
	},
}

func init() {
	completionCmd.Flags().BoolVar(&flagCompletionInstall, "install", false,
		"Auto-detect your shell and install completions permanently")

	// Disable cobra's built-in completion command
	rootCmd.CompletionOptions.DisableDefaultCmd = true

	// Add our custom one
	rootCmd.AddCommand(completionCmd)
}

func printCompLine(s string) {
	fmt.Println(ui.StripEmoji(s))
}

// runCompletionInstall auto-detects the user's shell and installs
// tab-completion permanently.
func runCompletionInstall() error {
	shell := detectShell()
	return installForShell(shell)
}

func installForShell(shell string) error {
	normalized := strings.ToLower(strings.TrimSpace(shell))
	switch normalized {
	case "zsh":
		return installZsh()
	case "bash":
		return installBash()
	case "fish":
		return installFish()
	case "powershell", "pwsh":
		return installPowerShell()
	case "ksh", "rksh", "sh", "csh", "tcsh":
		printCompLine(ui.Theme.WarningStyle.Render(
			fmt.Sprintf("\n  [WARN] Shell %q does not support programmable Cobra completions.", shell)))
		printCompLine(ui.Theme.MutedStyle.Render(
			"         Install completions for a supported shell instead:"))
		printCompLine(ui.Theme.InfoStyle.Render(
			"           peep completion zsh --install"))
		printCompLine(ui.Theme.InfoStyle.Render(
			"           peep completion bash --install"))
		printCompLine(ui.Theme.InfoStyle.Render(
			"           peep completion fish --install"))
		printCompLine(ui.Theme.InfoStyle.Render(
			"           peep completion powershell --install"))
		fmt.Println()
		return nil
	default:
		errMsg := fmt.Sprintf("could not detect shell (got %q)", shell)
		printCompLine(ui.Theme.ErrorStyle.Render(
			fmt.Sprintf("\n  [FAIL] Could not detect your shell (got %q).", ui.SanitizeUntrusted(shell))))
		printCompLine(ui.Theme.MutedStyle.Render(
			"         Specify the shell explicitly:"))
		printCompLine(ui.Theme.InfoStyle.Render(
			"           peep completion zsh --install"))
		printCompLine(ui.Theme.InfoStyle.Render(
			"           peep completion bash --install"))
		printCompLine(ui.Theme.InfoStyle.Render(
			"           peep completion fish --install"))
		printCompLine(ui.Theme.InfoStyle.Render(
			"           peep completion powershell --install"))
		fmt.Println()
		return newSilentExitError(errMsg)
	}
}

func detectShell() string {
	return detectShellFromEnv(runtime.GOOS, os.Getenv)
}

// detectShellFromEnv determines the active shell across Windows, macOS, Linux, AIX, and BSDs.
func detectShellFromEnv(goos string, getenv func(string) string) string {
	if goos == "windows" {
		// Check Git Bash / MSYS2 / Cygwin / zsh on Windows BEFORE defaulting to PowerShell
		if sh := getenv("SHELL"); sh != "" {
			base := shellBaseName(sh)
			switch base {
			case "bash", "zsh", "fish":
				return base
			case "pwsh", "powershell":
				return "powershell"
			}
		}
		if getenv("MSYSTEM") != "" {
			return "bash"
		}
		return "powershell"
	}

	// Unix: PowerShell Core (pwsh) exports PSModulePath inside interactive sessions
	// while preserving the login $SHELL (e.g. /bin/zsh).
	if getenv("PSModulePath") != "" {
		return "powershell"
	}

	shell := getenv("SHELL")
	if shell == "" {
		return "unknown"
	}
	base := shellBaseName(shell)
	if base == "pwsh" {
		return "powershell"
	}
	if base == "" {
		return "unknown"
	}
	return base
}

// shellBaseName extracts the lowercase binary name from either Unix or Windows paths.
func shellBaseName(path string) string {
	path = strings.TrimSpace(path)
	if idx := strings.LastIndexAny(path, `/\`); idx != -1 {
		path = path[idx+1:]
	}
	path = strings.ToLower(path)
	path = strings.TrimSuffix(path, ".exe")
	return path
}

// ─────────────────────────────────────────────
// Zsh
// ─────────────────────────────────────────────

func installZsh() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("could not find home directory: %w", err)
	}

	// 1. Write completion script to ~/.peep/completions/_peep
	completionDir := filepath.Join(home, ".peep", "completions")
	if err := os.MkdirAll(completionDir, 0755); err != nil {
		return fmt.Errorf("could not create %s: %w", completionDir, err)
	}

	completionFile := filepath.Join(completionDir, "_peep")
	var buf bytes.Buffer
	if err := rootCmd.GenZshCompletion(&buf); err != nil {
		return fmt.Errorf("could not generate zsh completion: %w", err)
	}
	if err := os.WriteFile(completionFile, buf.Bytes(), 0644); err != nil {
		return fmt.Errorf("could not write %s: %w", completionFile, err)
	}

	// 2. Append fpath + compinit to .zshrc (only if not already present)
	zshrc := filepath.Join(home, ".zshrc")
	slashDir := filepath.ToSlash(completionDir)
	marker := "# peep shell completion"
	sourceLine := fmt.Sprintf(
		"\n%s\nfpath=(\"%s\" $fpath)\nautoload -Uz compinit && compinit\n",
		marker, slashDir)

	if err := appendIfMissing(zshrc, marker, sourceLine); err != nil {
		return fmt.Errorf("could not update %s: %w", zshrc, err)
	}

	printSuccess("zsh", zshrc, fmt.Sprintf("source \"%s\"", filepath.ToSlash(zshrc)))
	return nil
}

// ─────────────────────────────────────────────
// Bash
// ─────────────────────────────────────────────

// selectBashRCFile picks the appropriate Bash startup file for the OS.
// On macOS, Terminal.app and iTerm2 open login shells (~/.bash_profile) rather
// than ~/.bashrc unless ~/.bash_profile explicitly sources ~/.bashrc.
func selectBashRCFile(home, goos string) string {
	bashrc := filepath.Join(home, ".bashrc")
	if goos != "darwin" {
		return bashrc
	}

	bashProfile := filepath.Join(home, ".bash_profile")
	if _, err := os.Stat(bashrc); err == nil {
		if data, readErr := os.ReadFile(bashProfile); readErr == nil && strings.Contains(string(data), ".bashrc") {
			return bashrc
		}
	}
	return bashProfile
}

func installBash() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("could not find home directory: %w", err)
	}

	// Write completion script to ~/.peep/completions/peep.bash
	completionDir := filepath.Join(home, ".peep", "completions")
	if err := os.MkdirAll(completionDir, 0755); err != nil {
		return fmt.Errorf("could not create %s: %w", completionDir, err)
	}

	completionFile := filepath.Join(completionDir, "peep.bash")
	var buf bytes.Buffer
	if err := rootCmd.GenBashCompletionV2(&buf, true); err != nil {
		return fmt.Errorf("could not generate bash completion: %w", err)
	}
	if err := os.WriteFile(completionFile, buf.Bytes(), 0644); err != nil {
		return fmt.Errorf("could not write %s: %w", completionFile, err)
	}

	// Append source line to the appropriate bash startup file (forward slashes + quotes for Windows Git Bash & spaces)
	rcFile := selectBashRCFile(home, runtime.GOOS)
	slashCompletion := filepath.ToSlash(completionFile)
	marker := "# peep shell completion"
	sourceLine := fmt.Sprintf("\n%s\nsource \"%s\"\n", marker, slashCompletion)

	if err := appendIfMissing(rcFile, marker, sourceLine); err != nil {
		return fmt.Errorf("could not update %s: %w", rcFile, err)
	}

	printSuccess("bash", rcFile, fmt.Sprintf("source \"%s\"", filepath.ToSlash(rcFile)))
	if runtime.GOOS == "darwin" {
		printCompLine(ui.Theme.MutedStyle.Render(
			"  Note: macOS /bin/bash 3.2 requires bash-completion@2 (brew install bash-completion@2) or Homebrew bash."))
		fmt.Println()
	}
	return nil
}

// ─────────────────────────────────────────────
// Fish
// ─────────────────────────────────────────────

func installFish() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("could not find home directory: %w", err)
	}

	// Fish completions auto-load from ~/.config/fish/completions/
	completionDir := filepath.Join(home, ".config", "fish", "completions")
	if err := os.MkdirAll(completionDir, 0755); err != nil {
		return fmt.Errorf("could not create %s: %w", completionDir, err)
	}

	completionFile := filepath.Join(completionDir, "peep.fish")
	var buf bytes.Buffer
	if err := rootCmd.GenFishCompletion(&buf, true); err != nil {
		return fmt.Errorf("could not generate fish completion: %w", err)
	}
	if err := os.WriteFile(completionFile, buf.Bytes(), 0644); err != nil {
		return fmt.Errorf("could not write %s: %w", completionFile, err)
	}

	// Fish auto-loads from this directory — no rc edit needed
	fmt.Println()
	printCompLine(ui.Theme.BoldStyle.Render("  [OK] Fish completions installed!"))
	fmt.Println()
	printCompLine(ui.Theme.MutedStyle.Render(fmt.Sprintf("  Wrote: %s", completionFile)))
	printCompLine(ui.Theme.MutedStyle.Render("  Fish auto-loads from this directory — no config changes needed."))
	fmt.Println()
	printCompLine(ui.Theme.InfoStyle.Render("  Restart your terminal or run:"))
	printCompLine(ui.Theme.InfoStyle.Render(fmt.Sprintf("    source \"%s\"", filepath.ToSlash(completionFile))))
	fmt.Println()
	return nil
}

// ─────────────────────────────────────────────
// PowerShell
// ─────────────────────────────────────────────

func installPowerShell() error {
	// Find the PowerShell profile path
	profilePath := getPowerShellProfile()
	if profilePath == "" {
		printCompLine(ui.Theme.ErrorStyle.Render("\n  [FAIL] Could not determine PowerShell profile path."))
		printCompLine(ui.Theme.MutedStyle.Render("         Run this in PowerShell to find it:"))
		printCompLine(ui.Theme.InfoStyle.Render("           echo $PROFILE"))
		fmt.Println()
		printCompLine(ui.Theme.MutedStyle.Render("         Then add this line to your profile:"))
		printCompLine(ui.Theme.InfoStyle.Render("           peep completion powershell | Out-String | Invoke-Expression"))
		return newSilentExitError("could not determine PowerShell profile path")
	}

	// Ensure the profile directory exists
	profileDir := filepath.Dir(profilePath)
	if err := os.MkdirAll(profileDir, 0755); err != nil {
		return fmt.Errorf("could not create profile directory %s: %w", profileDir, err)
	}

	// Append to PowerShell profile
	marker := "# peep shell completion"
	sourceLine := fmt.Sprintf("\n%s\npeep completion powershell | Out-String | Invoke-Expression\n", marker)

	if err := appendIfMissing(profilePath, marker, sourceLine); err != nil {
		return fmt.Errorf("could not update %s: %w", profilePath, err)
	}

	fmt.Println()
	printCompLine(ui.Theme.BoldStyle.Render("  [OK] PowerShell completions installed!"))
	fmt.Println()
	printCompLine(ui.Theme.MutedStyle.Render(fmt.Sprintf("  Updated: %s", profilePath)))
	fmt.Println()
	printCompLine(ui.Theme.InfoStyle.Render("  Restart PowerShell or run:"))
	printCompLine(ui.Theme.InfoStyle.Render(fmt.Sprintf("    . \"%s\"", profilePath)))
	fmt.Println()
	if runtime.GOOS == "windows" {
		printCompLine(ui.Theme.WarningStyle.Render("  [WARN] If you get an execution policy error, run:"))
		printCompLine(ui.Theme.InfoStyle.Render("    Set-ExecutionPolicy RemoteSigned -Scope CurrentUser"))
		fmt.Println()
	}
	return nil
}

func getPowerShellProfile() string {
	// Prefer whichever PowerShell edition matches the current session's PSModulePath
	candidates := []string{"pwsh", "powershell"}
	psMod := strings.ToLower(os.Getenv("PSModulePath"))
	if strings.Contains(psMod, "windowspowershell") && !strings.Contains(psMod, `\powershell\modules`) {
		candidates = []string{"powershell", "pwsh"}
	}

	for _, ps := range candidates {
		out, err := exec.Command(ps, "-NoProfile", "-Command", "echo $PROFILE").Output()
		if err == nil {
			path := strings.TrimSpace(string(out))
			if path != "" {
				return path
			}
		}
	}
	return ""
}

// ─────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────

// appendIfMissing APPENDS content to a file ONLY if the marker string
// is not already present. Creates the file if it doesn't exist.
// NEVER overwrites existing content — always appends.
func appendIfMissing(filePath, marker, content string) error {
	// Read existing content (if file exists)
	existing, err := os.ReadFile(filePath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("could not read %s: %w", filePath, err)
	}

	// Check if already installed — skip if marker is found
	if strings.Contains(string(existing), marker) {
		return nil // already present, do nothing
	}

	// APPEND to file (O_APPEND | O_CREATE | O_WRONLY) — never truncates
	f, err := os.OpenFile(filePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("could not open %s for appending: %w", filePath, err)
	}
	defer f.Close()

	if _, err := f.WriteString(content); err != nil {
		return fmt.Errorf("could not append to %s: %w", filePath, err)
	}

	return nil
}

func printSuccess(shell, rcFile, reloadCmd string) {
	fmt.Println()
	printCompLine(ui.Theme.BoldStyle.Render(fmt.Sprintf("  [OK] %s completions installed!", shell)))
	fmt.Println()
	printCompLine(ui.Theme.MutedStyle.Render(fmt.Sprintf("  Updated: %s", rcFile)))
	fmt.Println()
	printCompLine(ui.Theme.InfoStyle.Render("  Restart your terminal, or run:"))
	printCompLine(ui.Theme.InfoStyle.Render(fmt.Sprintf("    %s", reloadCmd)))
	fmt.Println()
}
