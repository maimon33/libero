#!/bin/sh
# Installs or updates the Libero agent on a Linux machine with systemd.
#   curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/install.sh | sudo sh -s -- HUB [code]
# To also allow things on this machine, add --allow as often as needed. It works with an update too, without HUB:
#   ... | sudo sh -s -- --allow 'checks disk ports' --allow docker --allow 'logs --unit nginx'
# The page fills in HUB: the address for agents, https://libero-hub.<account>.workers.dev
set -eu

main() {
  hub="" code="" # the code is from the page, and the agent still needs your approval
  allow="" # one job for each line
  while [ $# -gt 0 ]; do
    case "$1" in
      --allow)
        [ -n "${2:-}" ] || die "--allow needs a job, such as docker or 'checks disk ports'"
        case "$2" in
          checks\ * | logs\ * | docker | system | websites | websites\ *) ;;
          *) die "can't allow '$2'" ;;
        esac
        allow="$allow$2
"
        shift
        ;;
      -*) die "unknown option $1" ;;
      *) if [ -z "$hub" ]; then hub="$1"; elif [ -z "$code" ]; then code="$1"; else die "unexpected $1"; fi ;;
    esac
    shift
  done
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
  if [ -f "$enrolled" ]; then
    allow_all
    return
  fi
  if [ -n "$code" ]; then
    echo "$code" | runuser -u libero -- /usr/local/bin/liberod enroll --hub "$hub"
  else
    # stdin is this script, so ask the terminal.
    runuser -u libero -- /usr/local/bin/liberod enroll --hub "$hub" </dev/tty
  fi
  systemctl start liberod
  allow_all
  echo "Running. Check that the page shows the same fingerprint, then approve it."
}

# Allows each job on its own, so one that isn't possible here doesn't stop the others.
allow_all() {
  [ -n "$allow" ] || return 0
  curl -fsSL -o allow.sh "${LIBERO_SCRIPTS:-https://raw.githubusercontent.com/maimon33/libero/main}/allow.sh"
  failed=""
  set -f # a pattern such as *.log is for the agent
  while read -r job; do
    [ -n "$job" ] || continue
    # shellcheck disable=SC2086 # the words are its options
    sh allow.sh $job </dev/null || failed="$failed
  $job"
  done <<EOF
$allow
EOF
  set +f
  [ -z "$failed" ] || die "the agent is installed, but these are not allowed yet. The reason is above:$failed"
}

die() {
  echo "error: $1" >&2
  exit 1
}

# Last line, so a download that stops halfway runs nothing.
main "$@"
