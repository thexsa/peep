// Keep legacy TLS 1.2 SHA-1 ServerKeyExchange (Go 1.25+) and <1024-bit RSA (Go 1.24+)
// endpoints reachable so peep can complete handshakes and emit diagnostic findings.
//go:debug tlssha1=1
//go:debug rsa1024min=0
package main

import (
	"os"
	"runtime"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/thexsa/peep/internal/cli"
)

func init() {
	// AIX terminals don't respond to termenv's OSC color queries,
	// causing the program to hang during terminal capability detection.
	// Force ANSI color profile on AIX to bypass the query entirely.
	if runtime.GOOS == "aix" {
		lipgloss.DefaultRenderer().SetColorProfile(termenv.ANSI)
	}
}

func main() {
	if err := cli.Execute(); err != nil {
		os.Exit(cli.ExitCode(err))
	}
}
