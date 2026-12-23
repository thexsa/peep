# Contributing to peep

Thanks for your interest in contributing! peep is a small project and every contribution matters — whether it's a bug fix, a new feature, or a docs improvement.

## Prerequisites

- **Go 1.23+**
- **git**

## Getting Started

```bash
git clone https://github.com/thexsa/peep.git
cd peep
make build   # CGO_ENABLED=0 go build -trimpath ...
make test
```

## Project Structure

| Directory              | Purpose                                                                           |
| ---------------------- | --------------------------------------------------------------------------------- |
| `cmd/peep/`            | Entry point and process exit code mapping (`0`, `1`, `2`)                         |
| `internal/probe/`      | TLS/STARTTLS/RDP/SQL handshakes, ALPN, mTLS detection, and SNI/connect-to routing |
| `internal/analyzer/`   | Certificate, chain, offline PEM/DER bundle, key-match, OCSP, CRL, CT, and ciphers |
| `internal/education/`  | Built-in documentation content, warning codes, and `--explain` remediation        |
| `internal/ui/`         | Terminal rendering, chain diagrams, and multi-target drift tables (lipgloss)      |
| `internal/cli/`        | Cobra commands, persistent flags, multi-target batch runner, and examples         |
| `internal/updater/`    | SHA-256-verified self-update and Windows user-scope `PATH` setup                  |
| `site/`                | Static GitHub Pages documentation site (`.github/workflows/pages.yml`)            |

## Code Style

- Run `gofmt` and `go vet` before committing. No external linters required.

## Making Changes

1. Fork the repo
2. Create a feature branch (`git checkout -b my-feature`)
3. Make your changes
4. Run `go test -race ./...` and `go vet ./...` (if editing `internal/education/docs_content.go`, ensure `docs.json` stays in sync; if editing `site/`, ensure `.github/workflows/pages.yml` validation passes)
5. Open a PR with a clear description of what changed and why

## What to Contribute

- Bug fixes
- New protocol support
- Documentation improvements
- New educational topics
- UI improvements

## What to Avoid

- **Don't add external dependencies without discussion first.** Open an issue to propose it.
- **Don't break existing JSON output format** — it's a public API. Keep schema extensions strictly additive (`omitempty`), or propose breaking changes in an issue first.

## Questions?

Open an issue. We're happy to help.
