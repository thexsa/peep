package cli

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/thexsa/peep/internal/ui"
)

//go:embed manpage/peep.1
var embeddedManRoff string

//go:embed manpage/peep.1.txt
var embeddedManText string

const systemMan1Dir = "/usr/local/share/man/man1"

var (
	flagManInstall bool
	flagManRoff    bool
)

var manCmd = &cobra.Command{
	Use:   "man",
	Short: "Display or install the full peep manual page",
	Long: `Display the full peep(1) manual page embedded directly in the binary.

On interactive Unix terminals, peep renders the manual using man/mandoc and
opens it in your pager ($PAGER, less, or more). When piped, on Windows, or
with --plain-text (-p), peep emits a clean 7-bit ASCII manual directly to
standard output.

Examples:
  peep man              Read the full manual page
  peep man -p           Print clean 7-bit ASCII manual without a pager
  peep man --install    Install peep.1 into your Unix manpath for 'man peep'
  peep man --roff       Print the raw troff man(1) source to stdout`,
	Args: cobra.NoArgs,
	RunE: runMan,
}

func init() {
	manCmd.Flags().BoolVar(&flagManInstall, "install", false, "Install peep.1 into the local Unix manpath so 'man peep' works")
	manCmd.Flags().BoolVar(&flagManRoff, "roff", false, "Print the raw troff man(1) source to stdout")
	rootCmd.AddCommand(manCmd)
}

func runMan(cmd *cobra.Command, args []string) error {
	if showExamples(cmd.Name()) {
		return nil
	}

	if flagPlainText {
		ui.EnablePlainText()
	}

	if flagManInstall && flagManRoff {
		return fmt.Errorf("cannot combine --install and --roff")
	}

	out := cmd.OutOrStdout()

	if flagManRoff {
		_, err := io.WriteString(out, embeddedManRoff)
		return err
	}

	if flagManInstall {
		return installManPageForOS(runtime.GOOS, out)
	}

	// Non-TTY, --plain-text (-p), or Windows: emit clean 7-bit ASCII directly
	// to stdout without risking pager hangs in pipes, tests, or Windows consoles.
	if runtime.GOOS == "windows" || flagPlainText || !isInteractiveStdout(out) {
		_, err := io.WriteString(out, embeddedManText)
		return err
	}

	return displayManInteractive(out)
}

func isInteractiveStdout(w io.Writer) bool {
	if flagPlainText {
		return false
	}
	f, ok := w.(*os.File)
	if !ok || f != os.Stdout {
		return false
	}
	return ui.IsInteractiveTTY()
}

func displayManInteractive(out io.Writer) error {
	// 1. Try GNU man (`man -l -`) if available.
	if manPath, err := exec.LookPath("man"); err == nil && isGNUMan(manPath) {
		c := exec.Command(manPath, "-l", "-")
		c.Stdin = strings.NewReader(embeddedManRoff)
		c.Stdout = os.Stdout
		c.Stderr = os.Stderr
		if err := c.Run(); err == nil {
			return nil
		}
	}

	// 2. Try mandoc piped into $PAGER / less -R / more.
	if mandocPath, err := exec.LookPath("mandoc"); err == nil {
		width := ui.TermWidth()
		if width < 60 {
			width = 60
		} else if width > 100 {
			width = 100
		}
		mc := exec.Command(mandocPath, "-O", fmt.Sprintf("width=%d", width))
		mc.Stdin = strings.NewReader(embeddedManRoff)
		if rendered, err := mc.Output(); err == nil && len(rendered) > 0 {
			if pipeToPager(rendered) == nil {
				return nil
			}
		}
	}

	// 3. Fallback: pipe clean 7-bit ASCII text into $PAGER / less -R / more.
	if pipeToPager([]byte(embeddedManText)) == nil {
		return nil
	}

	// 4. Final fallback: write clean ASCII text directly to stdout.
	_, err := io.WriteString(out, embeddedManText)
	return err
}

func isGNUMan(manPath string) bool {
	out, err := exec.Command(manPath, "--version").Output()
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(string(out)), "man")
}

func pipeToPager(content []byte) error {
	var candidates [][]string

	if pagerEnv := strings.TrimSpace(os.Getenv("PAGER")); pagerEnv != "" {
		if fields := strings.Fields(pagerEnv); len(fields) > 0 {
			candidates = append(candidates, fields)
		}
	}
	candidates = append(candidates,
		[]string{"less", "-R"},
		[]string{"more"},
	)

	for _, argv := range candidates {
		binPath, err := exec.LookPath(argv[0])
		if err != nil {
			continue
		}
		cmd := exec.Command(binPath, argv[1:]...)
		cmd.Stdin = bytes.NewReader(content)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}

	return errors.New("no pager available")
}

func installManPageForOS(goos string, out io.Writer) error {
	if goos == "windows" {
		fmt.Fprintln(out, "Windows does not use Unix man pages.")
		fmt.Fprintln(out, "Run 'peep man' directly to read the full manual in your terminal.")
		return nil
	}

	exePath, _ := os.Executable()
	homeDir, _ := os.UserHomeDir()
	envManDir := strings.TrimSpace(os.Getenv("PEEP_MAN_DIR"))

	destDir, fallbackDir, isUserLocal, err := resolveManInstallDir(
		envManDir,
		exePath,
		homeDir,
		dirWritable,
	)
	if err != nil {
		return err
	}

	destPath, alreadyCurrent, writeErr := writeManPageIdempotent(destDir, []byte(embeddedManRoff))
	if writeErr != nil && fallbackDir != "" && isPermissionError(writeErr) {
		destDir = fallbackDir
		isUserLocal = true
		destPath, alreadyCurrent, writeErr = writeManPageIdempotent(destDir, []byte(embeddedManRoff))
		if writeErr == nil {
			fmt.Fprintf(out, "Note: %s requires elevated privileges; installed for current user instead.\n", systemMan1Dir)
		}
	}
	if writeErr != nil {
		return fmt.Errorf("failed to install man page to %s: %w", destDir, writeErr)
	}

	if alreadyCurrent {
		fmt.Fprintf(out, "Man page is already up to date at %s\n", destPath)
	} else {
		fmt.Fprintf(out, "Installed man page to %s\n", destPath)
	}
	fmt.Fprintln(out, "Run: man peep")

	if isUserLocal && envManDir == "" {
		userManRoot := filepath.Dir(destDir)
		if !manpathContains(os.Getenv("MANPATH"), userManRoot) {
			fmt.Fprintln(out)
			fmt.Fprintln(out, "Note: If 'man peep' cannot find the page (common on AIX or minimal shells),")
			fmt.Fprintln(out, "add ~/.local/share/man to your MANPATH:")
			fmt.Fprintln(out, "  export MANPATH=\"$HOME/.local/share/man:${MANPATH:-}\"")
		}
	}

	return nil
}

// resolveManInstallDir determines the preferred man1 directory (and optional
// user-local fallback when /usr/local/share/man/man1 was selected via exe path).
func resolveManInstallDir(
	envManDir string,
	exePath string,
	homeDir string,
	canWrite func(string) bool,
) (destDir string, fallbackDir string, isUserLocal bool, err error) {
	userMan1Dir := ""
	if strings.TrimSpace(homeDir) != "" {
		userMan1Dir = filepath.Join(homeDir, ".local", "share", "man", "man1")
	}

	if envManDir != "" {
		expanded := expandTildePath(envManDir)
		return expanded, "", userMan1Dir != "" && filepath.Clean(expanded) == filepath.Clean(userMan1Dir), nil
	}

	if canWrite(systemMan1Dir) {
		return systemMan1Dir, "", false, nil
	}

	if isUnderUsrLocalBin(exePath) {
		return systemMan1Dir, userMan1Dir, false, nil
	}

	if userMan1Dir == "" {
		return "", "", false, fmt.Errorf("cannot determine home directory for man page installation (set PEEP_MAN_DIR to override)")
	}
	return userMan1Dir, "", true, nil
}

func isUnderUsrLocalBin(exePath string) bool {
	if strings.TrimSpace(exePath) == "" {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	return filepath.ToSlash(filepath.Clean(filepath.Dir(exePath))) == "/usr/local/bin"
}

func dirWritable(dir string) bool {
	cur := filepath.Clean(dir)
	for {
		info, err := os.Stat(cur)
		if err == nil {
			if !info.IsDir() {
				return false
			}
			f, err := os.CreateTemp(cur, ".peep-man-check-*")
			if err != nil {
				return false
			}
			name := f.Name()
			_ = f.Close()
			_ = os.Remove(name)
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func writeManPageIdempotent(dir string, content []byte) (destPath string, alreadyCurrent bool, err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", false, err
	}

	destPath = filepath.Join(dir, "peep.1")
	if existing, err := os.ReadFile(destPath); err == nil && bytes.Equal(existing, content) {
		return destPath, true, nil
	}

	tmp, err := os.CreateTemp(dir, ".peep.1.tmp-*")
	if err != nil {
		return "", false, err
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return "", false, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return "", false, err
	}
	if err := tmp.Close(); err != nil {
		return "", false, err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return "", false, err
	}
	cleanupTmp = false
	return destPath, false, nil
}

func manpathContains(manpathEnv, target string) bool {
	if strings.TrimSpace(manpathEnv) == "" || strings.TrimSpace(target) == "" {
		return false
	}
	cleanTarget := filepath.Clean(target)
	for _, entry := range filepath.SplitList(manpathEnv) {
		if entry == "" {
			continue
		}
		if filepath.Clean(entry) == cleanTarget {
			return true
		}
	}
	return false
}
