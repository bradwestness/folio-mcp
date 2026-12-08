#!/usr/bin/env bash
# User-level installer for folio-mcp (Linux & macOS).
# Downloads and SHA-256-verifies the latest tagged GitHub Release binary, or builds from source.
set -euo pipefail

REPO="bradwestness/folio-mcp"
BIN_NAME="folio-mcp"
BIN_DIR="${FOLIO_MCP_BIN_DIR:-$HOME/.local/bin}"
REQUESTED_VERSION=""
FROM_SOURCE=0
RUN_DOCTOR=1
TMP_DIR=""
STAGED_BIN=""

cleanup() {
  if [[ -n "${STAGED_BIN:-}" ]]; then
    rm -f -- "$STAGED_BIN"
    STAGED_BIN=""
  fi
  if [[ -n "${TMP_DIR:-}" ]]; then
    rm -rf -- "$TMP_DIR"
    TMP_DIR=""
  fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

make_temp_dir() {
  local base="${TMPDIR:-/tmp}"
  base="${base%/}"
  mktemp -d "${base}/folio-mcp.XXXXXXXXXX"
}

usage() {
  cat <<'EOF'
folio-mcp installer (Linux & macOS — user-level, no sudo required)

Usage:
  install.sh [options]

Options:
  --version <vX.Y.Z>   Install a specific tagged release (default: latest release)
  --bin-dir <path>     Install directory (default: ~/.local/bin)
  --from-source        Build from source using cargo instead of downloading a release binary
  --no-doctor          Skip running `folio-mcp doctor` after installation
  -h, --help           Show this help message
EOF
}

log() {
  printf '[folio-mcp] %s\n' "${*:-}" >&2
}

die() {
  printf '[folio-mcp] ERROR: %s\n' "${*:-}" >&2
  exit 1
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version)
        [[ $# -ge 2 ]] || die "--version requires a value (e.g. v0.1.0)"
        REQUESTED_VERSION="$2"
        shift 2
        ;;
      --bin-dir)
        [[ $# -ge 2 ]] || die "--bin-dir requires a directory path"
        BIN_DIR="$2"
        shift 2
        ;;
      --from-source)
        FROM_SOURCE=1
        shift
        ;;
      --no-doctor)
        RUN_DOCTOR=0
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "unknown option: $1 (run with --help)"
        ;;
    esac
  done
  if [[ "$BIN_DIR" != "/" ]]; then
    BIN_DIR="${BIN_DIR%/}"
  fi
}

validate_tag() {
  local tag="$1"
  local tag_re='^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$'
  if [[ ! "$tag" =~ $tag_re ]]; then
    die "invalid release tag '$tag' (expected SemVer tag like v0.1.0)"
  fi
}

detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"

  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) printf '%s' "x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) printf '%s' "aarch64-unknown-linux-gnu" ;;
        *) die "unsupported Linux architecture: $arch (use --from-source)" ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        arm64|aarch64) printf '%s' "aarch64-apple-darwin" ;;
        x86_64|amd64) printf '%s' "x86_64-apple-darwin" ;;
        *) die "unsupported macOS architecture: $arch (use --from-source)" ;;
      esac
      ;;
    *)
      die "unsupported OS '$os' (use scripts/install.ps1 on Windows or --from-source)"
      ;;
  esac
}

resolve_latest_tag() {
  local api_url="https://api.github.com/repos/${REPO}/releases/latest"
  local body tag
  body="$(curl -fsSL --proto '=https' --tlsv1.2 \
    -H "Accept: application/vnd.github+json" \
    -H "User-Agent: folio-mcp-installer" \
    "$api_url")" || die "failed to query GitHub releases API ($api_url)"

  tag="$(printf '%s\n' "$body" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  [[ -n "$tag" ]] || die "could not determine latest release tag from GitHub API"
  printf '%s' "$tag"
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    die "neither sha256sum nor shasum is installed; cannot verify download integrity"
  fi
}

verify_checksum() {
  local sums_file="$1"
  local archive_name="$2"
  local archive_path="$3"

  local expected actual expected_lc actual_lc hex_re
  hex_re='^[0-9a-fA-F]{64}$'
  expected="$(awk -v name="$archive_name" '{ sub(/\r$/, "") } NF == 2 && ($2 == name || $2 == ("*" name)) { print $1; exit }' "$sums_file")"
  if [[ -z "$expected" ]]; then
    die "checksum for '$archive_name' not found in SHA256SUMS.txt"
  fi
  if [[ ! "$expected" =~ $hex_re ]]; then
    die "malformed SHA-256 entry in SHA256SUMS.txt for '$archive_name'"
  fi

  actual="$(compute_sha256 "$archive_path")"
  if [[ ! "$actual" =~ $hex_re ]]; then
    die "failed to compute valid SHA-256 digest for $archive_name"
  fi

  actual_lc="$(printf '%s' "$actual" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
  expected_lc="$(printf '%s' "$expected" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
  if [[ "$actual_lc" != "$expected_lc" ]]; then
    die "SHA-256 mismatch for $archive_name (expected $expected, got $actual)"
  fi
  log "SHA-256 verified: $actual_lc"
}

stage_and_install_binary() {
  local src="$1"
  mkdir -p "$BIN_DIR"
  STAGED_BIN="${BIN_DIR}/.${BIN_NAME}.tmp.$$"
  install -m 755 "$src" "$STAGED_BIN"
  mv -f "$STAGED_BIN" "${BIN_DIR}/${BIN_NAME}"
  STAGED_BIN=""
}

install_from_source() {
  command -v cargo >/dev/null 2>&1 || die "cargo is required for --from-source"
  mkdir -p "$BIN_DIR"
  log "Building $BIN_NAME from source via cargo..."
  TMP_DIR="$(make_temp_dir)"
  if [[ -n "$REQUESTED_VERSION" ]]; then
    validate_tag "$REQUESTED_VERSION"
    cargo install --git "https://github.com/${REPO}.git" --tag "$REQUESTED_VERSION" --locked --root "$TMP_DIR" "$BIN_NAME"
  else
    cargo install --git "https://github.com/${REPO}.git" --locked --root "$TMP_DIR" "$BIN_NAME"
  fi
  stage_and_install_binary "$TMP_DIR/bin/$BIN_NAME"
}

install_from_release() {
  command -v curl >/dev/null 2>&1 || die "curl is required"
  command -v tar >/dev/null 2>&1 || die "tar is required"

  local target tag archive_name base_url
  target="$(detect_target)"
  if [[ -n "$REQUESTED_VERSION" ]]; then
    tag="$REQUESTED_VERSION"
  else
    log "Resolving latest release from github.com/${REPO}..."
    tag="$(resolve_latest_tag)"
  fi
  validate_tag "$tag"

  archive_name="${BIN_NAME}-${target}.tar.gz"
  base_url="https://github.com/${REPO}/releases/download/${tag}"

  TMP_DIR="$(make_temp_dir)"

  log "Downloading ${archive_name} (${tag})..."
  curl -fsSL --proto '=https' --tlsv1.2 -o "$TMP_DIR/$archive_name" "${base_url}/${archive_name}" \
    || die "failed to download ${base_url}/${archive_name}"

  log "Downloading SHA256SUMS.txt..."
  curl -fsSL --proto '=https' --tlsv1.2 -o "$TMP_DIR/SHA256SUMS.txt" "${base_url}/SHA256SUMS.txt" \
    || die "failed to download ${base_url}/SHA256SUMS.txt"

  verify_checksum "$TMP_DIR/SHA256SUMS.txt" "$archive_name" "$TMP_DIR/$archive_name"

  mkdir -p "$TMP_DIR/extract"
  tar -xzf "$TMP_DIR/$archive_name" -C "$TMP_DIR/extract" "$BIN_NAME"
  if [[ ! -f "$TMP_DIR/extract/$BIN_NAME" || -L "$TMP_DIR/extract/$BIN_NAME" ]]; then
    die "archive did not contain expected regular binary '$BIN_NAME'"
  fi

  stage_and_install_binary "$TMP_DIR/extract/$BIN_NAME"
}

main() {
  if [[ $# -gt 0 ]]; then
    parse_args "$@"
  else
    # shellcheck disable=SC2119
    parse_args
  fi

  if [[ "$FROM_SOURCE" -eq 1 ]]; then
    install_from_source
  else
    install_from_release
  fi

  local installed="${BIN_DIR}/${BIN_NAME}"
  log "Installed: $installed ($("$installed" --version))"

  case ":${PATH:-}:" in
    *":${BIN_DIR}:"*) ;;
    *)
      log "Note: ${BIN_DIR} is not currently in your PATH."
      log "Add this to your shell profile: export PATH=\"${BIN_DIR}:\$PATH\""
      ;;
  esac

  if [[ "$RUN_DOCTOR" -eq 1 ]]; then
    echo ""
    "$installed" doctor || true
  fi

  cat <<EOF

Next step — add folio-mcp to your MCP client config (e.g. ~/.gemini/config/mcp_config.json):

{
  "mcpServers": {
    "folio": {
      "command": "${installed}",
      "args": ["serve"]
    }
  }
}
EOF
}

if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
  if [[ $# -gt 0 ]]; then
    main "$@"
  else
    # shellcheck disable=SC2119
    main
  fi
fi
