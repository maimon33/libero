#!/usr/bin/env bash
# Sets up the Libero hub on your own Cloudflare account. Needs Node 22 or later, and a domain on Cloudflare.
#   curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/setup-hub.sh | bash
set -euo pipefail

main() {
  local major
  major=$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)
  [ "$major" -ge 22 ] || { echo "error: install Node 22 or later first: https://nodejs.org" >&2; exit 1; }
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  echo "Downloading Libero"
  curl -fsSL "${LIBERO_SOURCE:-https://github.com/maimon33/libero/archive/refs/heads/main.tar.gz}" | tar -xz -C "$tmp" --strip-components=1
  cd "$tmp/hub"
  npm ci --no-audit --no-fund --loglevel=error
  node setup.mjs </dev/tty
}

main "$@"
