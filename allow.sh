#!/bin/sh
# Lets the Libero agent on this Linux machine do a job, and gives it only the rights that the job needs.
#   curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/allow.sh | sudo sh -s -- JOB [OPTIONS]
# Examples: logs --unit nginx    logs --file '/var/log/nginx/*.log'    docker    checks disk processes ports network
# The page shows the line for each job. It adds to /etc/libero/policy.json and never removes anything.
set -eu

main() {
  [ "$(id -u)" = 0 ] || die "run this with sudo"
  command -v systemctl >/dev/null || die "this needs systemd"
  agent=/usr/local/bin/liberod
  [ -x "$agent" ] || die "the agent is not installed here"
  "$agent" 2>&1 | grep -q 'liberod allow' || die "this agent is too old. Update it first with the command on its page"

  job="${1:-}"
  if [ "$job" = docker ] && [ $# = 1 ]; then
    [ -S /var/run/docker.sock ] || die "Docker is not running here"
    set -- docker --docker unix:///run/libero-docker/docker.sock
    proxy=yes
  fi
  "$agent" allow "$@"

  # The agent runs as its own user, so it also needs to be able to read the logs.
  groups=""
  files=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --unit) groups="$groups systemd-journal" ;;
      --file)
        groups="$groups adm"
        files="$files $2"
        ;;
    esac
    shift
  done
  dropin=/etc/systemd/system/liberod.service.d/libero-allow.conf
  if [ -n "$groups" ]; then
    [ ! -f "$dropin" ] || groups="$groups $(sed -n 's/^SupplementaryGroups=//p' "$dropin")"
    have=""
    for group in $groups; do
      case " $have " in *" $group "*) continue ;; esac
      ! getent group "$group" >/dev/null || have="${have:+$have }$group"
    done
    mkdir -p "$(dirname "$dropin")"
    printf '# Written by allow.sh, so that the agent can read logs.\n[Service]\nSupplementaryGroups=%s\n' "$have" >"$dropin"
    echo "The agent can now read what these groups can: $have"
  fi

  if [ "${proxy:-}" = yes ]; then
    cat >/etc/systemd/system/liberod-docker.service <<'UNIT'
[Unit]
Description=Tells the Libero agent which containers there are, and nothing else
After=docker.service

[Service]
ExecStart=/usr/local/bin/liberod docker-proxy
Restart=always
RestartSec=5
# Root owns Docker's socket. The agent's group may only use this service's socket.
Group=libero
RuntimeDirectory=libero-docker
RuntimeDirectoryMode=0750
UMask=0117
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --quiet liberod-docker
    systemctl restart liberod-docker
  fi

  systemctl daemon-reload
  systemctl restart liberod
  # Patterns such as *.log are meant to expand here.
  for file in $files; do
    [ -e "$file" ] || continue
    if ! runuser -u libero -G adm -- test -r "$file"; then
      echo "note: the agent can't read $file. To allow that: sudo setfacl -m u:libero:r '$file'"
    fi
  done
  echo "Done. Tick the job on the agent's page if you haven't yet."
}

die() {
  echo "error: $1" >&2
  exit 1
}

# Last line, so a download that stops halfway runs nothing.
main "$@"
