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
    | sed 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')

  if [ -z "${VERSION}" ]; then
    error "Could not determine the latest version. Check your internet connection or visit:
  https://github.com/${REPO}/releases"
  fi
}

# ---------------------------------------------------------------------------
# Ask user for install location (interactive)
# ---------------------------------------------------------------------------

choose_install_dir() {
  if [ -n "${PEEP_INSTALL_DIR:-}" ]; then
    INSTALL_DIR="${PEEP_INSTALL_DIR}"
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
      # Create directory if it doesn't exist.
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
      INSTALL_DIR="${custom_path}"
      NEED_SUDO="false"
      # Create directory if it doesn't exist.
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
      # Use sudo if not already root.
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

  # Compute actual checksum (sha256sum on Linux, shasum on macOS, openssl on AIX).
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "${binary_path}" | awk '{print $1}')
  elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "${binary_path}" | awk '{print $1}')
  elif command -v openssl >/dev/null 2>&1; then
    actual=$(openssl dgst -sha256 "${binary_path}" | awk '{print $NF}')
  else
    error "Neither sha256sum, shasum, nor openssl found — aborting because SHA-256 checksum cannot be verified."
  fi

  if [ "${actual}" != "${expected}" ]; then
    error "Checksum verification failed!
  Expected: ${expected}
  Got:      ${actual}
  The downloaded binary may be corrupted or tampered with."
  fi

  info "Checksum verified ✓"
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

  # Ask user where to install.
  choose_install_dir

  # Create a temp directory for downloads (with POSIX/AIX fallback).
  TMPDIR_INSTALL=$(mktemp -d 2>/dev/null || mktemp -d -t peep.XXXXXX 2>/dev/null || {
    d="${TMPDIR:-/tmp}/peep-install.$$"
    mkdir -m 700 "${d}" && printf "%s" "${d}"
  })

  # Download the binary.
  printf "\nDownloading %s...\n" "${BINARY_NAME}"
  curl -sSfL -o "${TMPDIR_INSTALL}/${BINARY_NAME}" "${DOWNLOAD_URL}" || \
    error "Failed to download binary from:
  ${DOWNLOAD_URL}"

  # Download checksums (mandatory — installation fails closed if integrity cannot be verified).
  curl -sSfL -o "${TMPDIR_INSTALL}/checksums-sha256.txt" "${CHECKSUMS_URL}" || \
    error "Failed to download SHA-256 checksums from:
  ${CHECKSUMS_URL}"

  # Verify checksum.
  verify_checksum "${TMPDIR_INSTALL}/${BINARY_NAME}" "${TMPDIR_INSTALL}/checksums-sha256.txt"

  # Make binary executable.
  chmod +x "${TMPDIR_INSTALL}/${BINARY_NAME}"

  # Move binary to install location.
  if [ "${NEED_SUDO}" = "true" ]; then
    sudo mv "${TMPDIR_INSTALL}/${BINARY_NAME}" "${INSTALL_DIR}/peep"
  else
    mv "${TMPDIR_INSTALL}/${BINARY_NAME}" "${INSTALL_DIR}/peep"
  fi

  # Success message.
  printf "\n✓ peep %s installed to %s/peep\n" "${VERSION}" "${INSTALL_DIR}"
  printf "\nGet started:\n"
  printf "  peep google.com\n"
  printf "  peep --examples\n"
  printf "  peep --help\n"

  # Warn if install directory is not in PATH.
  if ! in_path "${INSTALL_DIR}"; then
    printf "\n⚠ %s is not in your PATH. Add it with:\n" "${INSTALL_DIR}"
    printf "  export PATH=\"%s:\$PATH\"\n" "${INSTALL_DIR}"
  fi
}

main
