package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func resetManTestFlags(t *testing.T) {
	t.Helper()
	origInstall := flagManInstall
	origRoff := flagManRoff
	origPlain := flagPlainText
	origExamples := flagExamples
	origOut := rootCmd.OutOrStdout()
	origErr := rootCmd.ErrOrStderr()

	flagManInstall = false
	flagManRoff = false
	flagPlainText = false
	flagExamples = false

	t.Cleanup(func() {
		flagManInstall = origInstall
		flagManRoff = origRoff
		flagPlainText = origPlain
		flagExamples = origExamples
		rootCmd.SetOut(origOut)
		rootCmd.SetErr(origErr)
		rootCmd.SetArgs(nil)
	})
}

func TestManPageInSync(t *testing.T) {
	docsPath := filepath.Join("..", "..", "docs", "peep.1")
	docsBytes, err := os.ReadFile(docsPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", docsPath, err)
	}

	embedPath := filepath.Join("manpage", "peep.1")
	embedBytes, err := os.ReadFile(embedPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", embedPath, err)
	}

	if !bytes.Equal(docsBytes, embedBytes) {
		t.Fatalf("docs/peep.1 and internal/cli/manpage/peep.1 are out of sync")
	}

	if string(docsBytes) != embeddedManRoff {
		t.Fatalf("embedded manpage/peep.1 does not match docs/peep.1")
	}

	if len(strings.TrimSpace(embeddedManText)) == 0 {
		t.Fatal("internal/cli/manpage/peep.1.txt is empty")
	}

	// Verify peep.1.txt is strictly 7-bit ASCII (no ANSI escapes, backspaces, or non-ASCII bytes).
	for i := 0; i < len(embeddedManText); i++ {
		b := embeddedManText[i]
		if b == '\n' || b == '\r' || b == '\t' || (b >= 0x20 && b <= 0x7E) {
			continue
		}
		t.Fatalf("peep.1.txt contains non-7-bit-ASCII byte 0x%02x at offset %d", b, i)
	}

	// Ensure neither embedded manual file leaks developer filesystem paths.
	for name, content := range map[string]string{
		"peep.1":     embeddedManRoff,
		"peep.1.txt": embeddedManText,
	} {
		for _, forbidden := range []string{"/Users/", "/home/"} {
			if strings.Contains(content, forbidden) {
				t.Errorf("%s must not contain build-host/personal path %q", name, forbidden)
			}
		}
	}
}

func TestManRoffOutput(t *testing.T) {
	resetManTestFlags(t)

	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"man", "--roff"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("peep man --roff failed: %v", err)
	}

	got := buf.String()
	if got != embeddedManRoff {
		t.Fatalf("peep man --roff output did not match embedded peep.1 (got %d bytes, want %d bytes)", len(got), len(embeddedManRoff))
	}
	if !strings.Contains(got, ".TH PEEP 1") {
		t.Errorf("peep man --roff missing .TH PEEP 1 header")
	}
}

func TestManNonTTYOutput(t *testing.T) {
	resetManTestFlags(t)

	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"man"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("peep man (non-TTY) failed: %v", err)
	}

	got := buf.String()
	if got != embeddedManText {
		t.Fatalf("peep man (non-TTY) output did not match embedded peep.1.txt")
	}

	requiredTokens := []string{
		"NAME",
		"SYNOPSIS",
		"DESCRIPTION",
		"COMMANDS",
		"OPTIONS",
		"PROTOCOLS",
		"EXIT STATUS",
		"ENVIRONMENT",
		"EXAMPLES",
		"EASTER EGGS",
		"SEE ALSO",
		"--save",
		"--sni",
		"--connect-to",
		"--key",
		"--fail",
		"--min-days",
		"SSL_CERT_FILE",
		"PEEP_NO_UPDATE_CHECK",
		"https://peepcli.com/",
	}
	for _, tok := range requiredTokens {
		if !strings.Contains(got, tok) {
			t.Errorf("peep man output missing required token %q", tok)
		}
	}
}

func TestManInstallWithEnvDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix man page install path test")
	}

	resetManTestFlags(t)
	tmpManDir := t.TempDir()
	t.Setenv("PEEP_MAN_DIR", tmpManDir)

	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"man", "--install"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("peep man --install failed: %v", err)
	}

	installedPath := filepath.Join(tmpManDir, "peep.1")
	written, err := os.ReadFile(installedPath)
	if err != nil {
		t.Fatalf("expected installed man page at %s: %v", installedPath, err)
	}
	if string(written) != embeddedManRoff {
		t.Fatalf("installed man page content mismatch")
	}
	if !strings.Contains(buf.String(), installedPath) {
		t.Errorf("expected output %q to mention installed path %q", buf.String(), installedPath)
	}

	// Second install should be idempotent.
	buf.Reset()
	rootCmd.SetArgs([]string{"man", "--install"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("second peep man --install failed: %v", err)
	}
	if !strings.Contains(buf.String(), "already up to date") {
		t.Errorf("expected idempotent message on second install, got: %q", buf.String())
	}
}

func TestManInstallWindowsMessage(t *testing.T) {
	var buf bytes.Buffer
	if err := installManPageForOS("windows", &buf); err != nil {
		t.Fatalf("installManPageForOS(windows) returned error: %v", err)
	}
	got := buf.String()
	if !strings.Contains(got, "Windows") || !strings.Contains(got, "peep man") {
		t.Errorf("unexpected Windows --install message: %q", got)
	}
}

func TestResolveManInstallDir(t *testing.T) {
	home := filepath.Join(string(os.PathSeparator), "var", "tmp", "peep-test-home")
	expectedUser := filepath.Join(home, ".local", "share", "man", "man1")

	t.Run("explicit PEEP_MAN_DIR override", func(t *testing.T) {
		dir, fb, isUser, err := resolveManInstallDir("/opt/custom/man1", "/usr/local/bin/peep", home, func(string) bool { return true })
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dir != "/opt/custom/man1" || fb != "" || isUser {
			t.Fatalf("got (%q, %q, %v), want (/opt/custom/man1, '', false)", dir, fb, isUser)
		}
	})

	t.Run("writable system man1 dir", func(t *testing.T) {
		dir, fb, isUser, err := resolveManInstallDir("", "/opt/bin/peep", home, func(string) bool { return true })
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dir != systemMan1Dir || fb != "" || isUser {
			t.Fatalf("got (%q, %q, %v), want (%q, '', false)", dir, fb, isUser, systemMan1Dir)
		}
	})

	t.Run("exe under /usr/local/bin with non-writable system dir provides user fallback", func(t *testing.T) {
		dir, fb, isUser, err := resolveManInstallDir("", "/usr/local/bin/peep", home, func(string) bool { return false })
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dir != systemMan1Dir || fb != expectedUser || isUser {
			t.Fatalf("got (%q, %q, %v), want (%q, %q, false)", dir, fb, isUser, systemMan1Dir, expectedUser)
		}
	})

	t.Run("non-writable system dir falls back to ~/.local/share/man/man1", func(t *testing.T) {
		dir, fb, isUser, err := resolveManInstallDir("", "/opt/bin/peep", home, func(string) bool { return false })
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dir != expectedUser || fb != "" || !isUser {
			t.Fatalf("got (%q, %q, %v), want (%q, '', true)", dir, fb, isUser, expectedUser)
		}
	})
}

func TestManInstallAndRoffMutuallyExclusive(t *testing.T) {
	resetManTestFlags(t)

	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"man", "--install", "--roff"})

	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected error when combining --install and --roff, got nil")
	}
}
