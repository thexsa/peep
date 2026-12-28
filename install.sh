#!/bin/sh
# install.sh — Install the peep binary from GitHub Releases.
# Usage: curl -sSfL https://raw.githubusercontent.com/thexsa/peep/main/install.sh | sh
#   or:  sh install.sh

set -e

REPO="thexsa/peep"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Use printf for POSIX portability (echo behavior varies across shells).
info()  { printf "  %s\n" "$@"; }
warn()  { printf "⚠ %s\n" "$@" >&2; }
error() { printf "✗ %s\n" "$@" >&2; exit 1; }

# Clean up temp directory on exit.
cleanup() {
  if [ -n "${TMPDIR_INSTALL:-}" ] && [ -d "${TMPDIR_INSTALL}" ]; then
    rm -rf "${TMPDIR_INSTALL}"
  fi
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------------------
# Detect OS
# ---------------------------------------------------------------------------

detect_os() {
  case "$(uname -s)" in
    Darwin) OS="darwin" ;;
    Linux)  OS="linux"  ;;
    AIX)    OS="aix"    ;;
    CYGWIN*|MINGW*|MSYS*)
      error "Windows shell detected. Run the PowerShell installer (no admin required):
  powershell -ExecutionPolicy Bypass -Command \"irm https://raw.githubusercontent.com/${REPO}/main/install.ps1 | iex\"
  Or download from GitHub Releases: https://github.com/${REPO}/releases" ;;
    *)
      error "Unsupported operating system: $(uname -s). Use 'go install' or download from GitHub Releases:
  https://github.com/${REPO}/releases" ;;
  esac
}

# ---------------------------------------------------------------------------
# Detect Architecture
# ---------------------------------------------------------------------------

detect_arch() {
  # On IBM AIX, uname -m returns a 12-hex-digit machine ID (not ppc64).
  if [ "${OS}" = "aix" ]; then
    ARCH="ppc64"
    return
  fi

  case "$(uname -m)" in
    x86_64|amd64)    ARCH="amd64"   ;;
    aarch64|arm64)   ARCH="arm64"   ;;
    ppc64le)         ARCH="ppc64le" ;;
    *)
      error "Unsupported architecture: $(uname -m)" ;;
  esac
}

# ---------------------------------------------------------------------------
# Determine latest release version
# ---------------------------------------------------------------------------

get_latest_version() {
  VERSION=$(curl -sSfL "https://api.github.com/repos/${REPO}/releases/latest" \
    | grep '"tag_name"' \
    | head -n 1 \
    | sed 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')

  if [ -z "${VERSION}" ]; then
    error "Could not determine the latest version. Check your internet connection or visit:
  https://github.com/${REPO}/releases"
  fi
  if ! printf '%s\n' "${VERSION}" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
    error "Invalid release version tag returned by GitHub API: ${VERSION}"
  fi
}

# ---------------------------------------------------------------------------
# Ask user for install location (interactive)
# ---------------------------------------------------------------------------

choose_install_dir() {
  if [ -n "${PEEP_INSTALL_DIR:-}" ]; then
    INSTALL_DIR="${PEEP_INSTALL_DIR}"
    case "${INSTALL_DIR}" in
      "~")
        INSTALL_DIR="${HOME}"
        ;;
      "~/"*)
        rest=${INSTALL_DIR#"~/"}
        INSTALL_DIR="${HOME}/${rest}"
        ;;
    esac
    NEED_SUDO="false"
    if [ ! -d "${INSTALL_DIR}" ]; then
      mkdir -p "${INSTALL_DIR}" 2>/dev/null || {
        error "Could not create directory: ${INSTALL_DIR}"
      }
      info "Created ${INSTALL_DIR}"
    fi
    return
  fi

  printf "\nWhere would you like to install peep?\n"
  printf "  1) /usr/local/bin  (may require sudo)\n"
  printf "  2) ~/.local/bin\n"
  printf "  3) Custom path\n"
  printf "Choose [1/2/3] (default: 1): "

  choice=""
  if [ -t 0 ]; then
    read -r choice || choice="1"
  elif ( : < /dev/tty ) 2>/dev/null; then
    read -r choice < /dev/tty || choice="1"
  else
    choice="1"
    printf "1 (non-interactive default)\n"
  fi

  case "${choice}" in
    2)
      INSTALL_DIR="${HOME}/.local/bin"
      NEED_SUDO="false"
      if [ ! -d "${INSTALL_DIR}" ]; then
        mkdir -p "${INSTALL_DIR}"
        info "Created ${INSTALL_DIR}"
      fi
      ;;
    3)
      printf "Enter install path: "
      custom_path=""
      if [ -t 0 ]; then
        read -r custom_path || custom_path=""
      elif ( : < /dev/tty ) 2>/dev/null; then
        read -r custom_path < /dev/tty || custom_path=""
      fi
      if [ -z "${custom_path}" ]; then
        error "No path provided."
      fi
      case "${custom_path}" in
        "~")
          custom_path="${HOME}"
          ;;
        "~/"*)
          rest=${custom_path#"~/"}
          custom_path="${HOME}/${rest}"
          ;;
      esac
      INSTALL_DIR="${custom_path}"
      NEED_SUDO="false"
      if [ ! -d "${INSTALL_DIR}" ]; then
        mkdir -p "${INSTALL_DIR}" 2>/dev/null || {
          error "Could not create directory: ${INSTALL_DIR}"
        }
        info "Created ${INSTALL_DIR}"
      fi
      ;;
    # Default to option 1 (empty input or explicit "1").
    *)
      INSTALL_DIR="/usr/local/bin"
      if [ "$(id -u)" -ne 0 ]; then
        NEED_SUDO="true"
      else
        NEED_SUDO="false"
      fi
      ;;
  esac
}

# ---------------------------------------------------------------------------
# Verify checksum
# ---------------------------------------------------------------------------

# Compute actual SHA-256 digest (sha256sum on Linux, shasum on macOS, openssl on AIX).
compute_sha256() {
  target_path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${target_path}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${target_path}" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "${target_path}" | awk '{print $NF}'
  else
    return 1
  fi
}

verify_checksum() {
  binary_path="$1"
  checksums_path="$2"

  if [ ! -f "${checksums_path}" ]; then
    error "Checksum file unavailable — aborting installation because SHA-256 integrity could not be verified."
  fi

  # Extract expected checksum for our exact binary name.
  binary_name="$(basename "${binary_path}")"
  expected=$(awk -v f="${binary_name}" '$2 == f || $2 == "*"f {print $1; exit}' "${checksums_path}")

  if [ -z "${expected}" ]; then
    error "No SHA-256 checksum entry found for ${binary_name} in checksums-sha256.txt — aborting."
  fi

  actual=$(compute_sha256 "${binary_path}") || \
    error "Neither sha256sum, shasum, nor openssl found — aborting because SHA-256 checksum cannot be verified."

  if [ "${actual}" != "${expected}" ]; then
    error "Checksum verification failed!
  Expected: ${expected}
  Got:      ${actual}
  The downloaded binary may be corrupted or tampered with."
  fi

  info "Checksum verified ✓"
}

# ---------------------------------------------------------------------------
# Best-effort man page installation (SHA-256 verified)
# ---------------------------------------------------------------------------

install_manpage() {
  MAN_INSTALLED_PATH=""
  checksums_path="${TMPDIR_INSTALL}/checksums-sha256.txt"

  # Skip silently on older releases that do not ship peep.1.
  expected_man=$(awk '$2 == "peep.1" || $2 == "*peep.1" {print $1; exit}' "${checksums_path}")
  if [ -z "${expected_man}" ]; then
    return 0
  fi

  # Determine matching share/man/man1 directory.
  if [ -n "${PEEP_MAN_DIR:-}" ]; then
    MAN_DIR="${PEEP_MAN_DIR}"
    case "${MAN_DIR}" in
      "~")
        MAN_DIR="${HOME}"
        ;;
      "~/"*)
        rest=${MAN_DIR#"~/"}
        MAN_DIR="${HOME}/${rest}"
        ;;
    esac
    MAN_NEED_SUDO="false"
  else
    case "${INSTALL_DIR}" in
      */bin)
        MAN_PREFIX="${INSTALL_DIR%/bin}"
        if [ -n "${MAN_PREFIX}" ]; then
          MAN_DIR="${MAN_PREFIX}/share/man/man1"
          MAN_NEED_SUDO="${NEED_SUDO}"
        else
          MAN_DIR="${HOME}/.local/share/man/man1"
          MAN_NEED_SUDO="false"
        fi
        ;;
      *)
        MAN_DIR="${HOME}/.local/share/man/man1"
        MAN_NEED_SUDO="false"
        ;;
    esac
  fi

  MAN_URL="https://github.com/${REPO}/releases/download/${VERSION}/peep.1"
  if ! curl -sSfL -o "${TMPDIR_INSTALL}/peep.1" "${MAN_URL}" 2>/dev/null; then
    warn "Could not download peep.1 man page (run 'peep man' or 'peep man --install' instead)."
    return 0
  fi

  actual_man=$(compute_sha256 "${TMPDIR_INSTALL}/peep.1" 2>/dev/null) || {
    warn "Could not verify peep.1 SHA-256 checksum — skipping man page install."
    return 0
  }

  if [ "${actual_man}" != "${expected_man}" ]; then
    warn "SHA-256 checksum mismatch for peep.1 — skipping man page install."
    return 0
  fi

  chmod 644 "${TMPDIR_INSTALL}/peep.1" 2>/dev/null || true

  if [ "${MAN_NEED_SUDO}" = "true" ]; then
    if sudo mkdir -p "${MAN_DIR}" 2>/dev/null && sudo chown 0:0 "${TMPDIR_INSTALL}/peep.1" 2>/dev/null && sudo mv "${TMPDIR_INSTALL}/peep.1" "${MAN_DIR}/peep.1" 2>/dev/null; then
      MAN_INSTALLED_PATH="${MAN_DIR}/peep.1"
    else
      warn "Could not install man page to ${MAN_DIR}/peep.1 (run 'peep man --install' later)."
    fi
  else
    if mkdir -p "${MAN_DIR}" 2>/dev/null && mv "${TMPDIR_INSTALL}/peep.1" "${MAN_DIR}/peep.1" 2>/dev/null; then
      MAN_INSTALLED_PATH="${MAN_DIR}/peep.1"
    else
      warn "Could not install man page to ${MAN_DIR}/peep.1 (run 'peep man --install' later)."
    fi
  fi

  return 0
}

# ---------------------------------------------------------------------------
# Check if a directory is in PATH
# ---------------------------------------------------------------------------

in_path() {
  case ":${PATH}:" in
    *":$1:"*) return 0 ;;
    *)        return 1 ;;
  esac
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

main() {
  printf "Installing peep...\n\n"

  detect_os
  detect_arch
  get_latest_version

  info "OS:      ${OS}"
  info "Arch:    ${ARCH}"
  info "Version: ${VERSION}"

  # Construct download URLs.
  BINARY_NAME="peep-${OS}-${ARCH}"
  DOWNLOAD_URL="https://github.com/${REPO}/releases/download/${VERSION}/${BINARY_NAME}"
  CHECKSUMS_URL="https://github.com/${REPO}/releases/download/${VERSION}/checksums-sha256.txt"

  choose_install_dir

  # Create a temp directory for downloads (with POSIX/AIX fallback).
  TMPDIR_INSTALL=$(mktemp -d 2>/dev/null || mktemp -d -t peep.XXXXXX 2>/dev/null || {
    d="${TMPDIR:-/tmp}/peep-install.$$"
    mkdir -m 700 "${d}" && printf "%s" "${d}"
  })

  printf "\nDownloading %s...\n" "${BINARY_NAME}"
  curl -sSfL -o "${TMPDIR_INSTALL}/${BINARY_NAME}" "${DOWNLOAD_URL}" || \
    error "Failed to download binary from:
  ${DOWNLOAD_URL}"

  # Download checksums (mandatory — installation fails closed if integrity cannot be verified).
  curl -sSfL -o "${TMPDIR_INSTALL}/checksums-sha256.txt" "${CHECKSUMS_URL}" || \
    error "Failed to download SHA-256 checksums from:
  ${CHECKSUMS_URL}"

  verify_checksum "${TMPDIR_INSTALL}/${BINARY_NAME}" "${TMPDIR_INSTALL}/checksums-sha256.txt"

  # Make binary executable with explicit 0755 permissions (independent of umask).
  chmod 0755 "${TMPDIR_INSTALL}/${BINARY_NAME}"

  if [ "${NEED_SUDO}" = "true" ]; then
    sudo mkdir -p "${INSTALL_DIR}"
    sudo chown 0:0 "${TMPDIR_INSTALL}/${BINARY_NAME}"
    sudo mv "${TMPDIR_INSTALL}/${BINARY_NAME}" "${INSTALL_DIR}/peep"
  else
    mkdir -p "${INSTALL_DIR}"
    mv "${TMPDIR_INSTALL}/${BINARY_NAME}" "${INSTALL_DIR}/peep"
  fi

  # Best-effort SHA-256-verified man page installation.
  install_manpage || true

  printf "\n✓ peep %s installed to %s/peep\n" "${VERSION}" "${INSTALL_DIR}"
  if [ -n "${MAN_INSTALLED_PATH:-}" ]; then
    printf "✓ man page installed to %s\n" "${MAN_INSTALLED_PATH}"
  fi
  printf "\nGet started:\n"
  printf "  peep google.com\n"
  printf "  peep --examples\n"
  printf "  peep man\n"
  printf "  peep --help\n"

  if ! in_path "${INSTALL_DIR}"; then
    printf "\n⚠ %s is not in your PATH. Add it with:\n" "${INSTALL_DIR}"
    printf "  export PATH=\"%s:\$PATH\"\n" "${INSTALL_DIR}"
  fi
}

main
