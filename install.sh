#!/usr/bin/env bash
# RunSR (rsr) installer.
#
#   curl -fsSL https://raw.githubusercontent.com/colwill/rsr/main/install.sh | bash
#
# Environment:
#   RSR_VERSION      release tag to install (default: latest)
#   RSR_INSTALL_DIR  install directory (default: rsr install's default, ~/.local/bin)
#   RSR_BASE_URL     download base URL, e.g. a mirror (takes precedence over RSR_VERSION)
#   RSR_OS, RSR_ARCH skip platform detection
set -euo pipefail

REPO="colwill/rsr"

say() { printf 'rsr-install: %s\n' "$*"; }
die() { printf 'rsr-install: error: %s\n' "$*" >&2; exit 1; }
from_source="build from source instead: cargo build --release && ./target/release/rsr install"

os="${RSR_OS:-}"
if [ -z "$os" ]; then
  case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=macos ;;
    *) die "unsupported OS '$(uname -s)'; $from_source" ;;
  esac
fi

arch="${RSR_ARCH:-}"
if [ -z "$arch" ]; then
  case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    armv7l | armv6l | armhf) arch=armv7 ;;
    i386 | i486 | i586 | i686) arch=i686 ;;
    riscv64) arch=riscv64 ;;
    *) die "unsupported architecture '$(uname -m)'; $from_source" ;;
  esac
fi

asset="rsr-${os}-${arch}"
if [ -n "${RSR_BASE_URL:-}" ]; then
  base="${RSR_BASE_URL%/}"
elif [ -n "${RSR_VERSION:-}" ]; then
  base="https://github.com/${REPO}/releases/download/${RSR_VERSION}"
else
  base="https://github.com/${REPO}/releases/latest/download"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fetch() { # url dest
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    die "curl or wget is required"
  fi
}

say "downloading ${base}/${asset}"
fetch "${base}/${asset}" "$tmp/rsr" || die "download failed: ${base}/${asset}"

# Unlike a bare download, verify the binary against the release's SHA256SUMS.
if fetch "${base}/SHA256SUMS" "$tmp/SHA256SUMS" 2>/dev/null; then
  expected="$(awk -v a="$asset" '$2 == a || $2 == "*"a { print $1 }' "$tmp/SHA256SUMS")"
  [ -n "$expected" ] || die "${asset} is not listed in SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$tmp/rsr" | awk '{ print $1 }')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$tmp/rsr" | awk '{ print $1 }')"
  else
    die "sha256sum or shasum is required to verify the download"
  fi
  [ "$expected" = "$actual" ] || die "checksum mismatch for ${asset}"
  say "checksum verified"
else
  say "warning: no SHA256SUMS found at ${base}; skipping checksum verification"
fi

chmod +x "$tmp/rsr"
# Catches wrong-architecture downloads and HTML error pages.
"$tmp/rsr" --version >/dev/null 2>&1 || die "the downloaded binary does not run on this machine (${os}/${arch})"

if [ -n "${RSR_INSTALL_DIR:-}" ]; then
  "$tmp/rsr" install --force --dir "$RSR_INSTALL_DIR"
else
  "$tmp/rsr" install --force
fi

say "$("$tmp/rsr" --version) is ready"

# rsr uses ccc 2.0.0+ automatically when it is installed; say whether it will.
ccc_bin="$(command -v ccc 2>/dev/null || true)"
[ -n "$ccc_bin" ] || { [ -x "$HOME/.local/bin/ccc" ] && ccc_bin="$HOME/.local/bin/ccc"; }
if [ -n "$ccc_bin" ]; then
  ccc_version="$("$ccc_bin" --version 2>/dev/null | awk '{ sub(/^v/, "", $NF); print $NF }')"
  case "$ccc_version" in
    2.0.0-*) say "found ccc ${ccc_version}: rsr uses ccc 2.0.0 or later, so upgrade it to add impact analysis" ;;
    [2-9].*|[1-9][0-9]*.*) say "found ccc ${ccc_version}: change briefs will include its impact analysis" ;;
    *) say "found ccc ${ccc_version:-(unknown version)}: rsr uses ccc 2.0.0 or later, so upgrade it to add impact analysis" ;;
  esac
fi

say "get started: cd <your repo> && rsr        (pair programming: rsr live)"
