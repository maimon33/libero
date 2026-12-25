#!/bin/sh
# Installs or updates the Libero agent on a Linux machine with systemd.
#   curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/install.sh | sudo sh -s -- HUB [code]
# The page fills in HUB: the address for agents, https://libero-hub.<account>.workers.dev
set -eu

main() {
  hub="${1:-}"
  code="${2:-}" # from the page. It works once, and the agent still needs your approval.
  from="${LIBERO_RELEASE:-https://github.com/maimon33/libero/releases/latest/download}"
  [ "$(id -u)" = 0 ] || die "run this with sudo"
  [ "$(uname -s)" = Linux ] || die "this installer is for Linux; for Kubernetes use install-k8s.sh"
  command -v systemctl >/dev/null || die "this installer needs systemd"
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) die "no build for $(uname -m)" ;;
  esac
  enrolled=/var/lib/libero/agent.json
  [ -f "$enrolled" ] || [ -n "$hub" ] || die "the agents' address from the page, such as https://libero-hub.YOUR-ACCOUNT.workers.dev"

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  file="libero-agent-linux-$arch.tar.gz"
  echo "Downloading $file"
  curl -fsSL -o "$file" "$from/$file"
  curl -fsSL -o SHA256SUMS "$from/SHA256SUMS"
  grep " $file\$" SHA256SUMS >sum || die "the release has no checksum for $file"
  sha256sum -c sum >/dev/null || die "the download is damaged"
  tar -xzf "$file"

  "linux-$arch/install.sh"
  [ -f "$enrolled" ] && return
  if [ -n "$code" ]; then
    echo "$code" | runuser -u libero -- /usr/local/bin/liberod enroll --hub "$hub"
  else
    # stdin is this script, so ask the terminal.
    runuser -u libero -- /usr/local/bin/liberod enroll --hub "$hub" </dev/tty
  fi
  systemctl start liberod
  echo "Running. Check that the page shows the same fingerprint, then approve it."
}

die() {
  echo "error: $1" >&2
  exit 1
}

# Last line, so a download that stops halfway runs nothing.
main "$@"
