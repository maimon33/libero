#!/usr/bin/env bash
# Checks a deployed hub from outside: check.sh HOST ACCESS_ISSUER
set -euo pipefail
base="${HUB_URL:-https://$1}" # HUB_URL is for trying this script locally
issuer="${2%/}"
fail() { echo "::error::$1"; exit 1; }

# Agents must reach the Worker without a login. A made-up code must be refused by the Worker itself.
# A new hostname can need a few minutes for its certificate.
reply=""
for _ in $(seq "${TRIES:-30}"); do
  reply=$(curl -sS --max-time 10 -X POST -H 'Content-Type: application/json' -d '{"code":"check"}' "$base/agent/enroll" || true)
  [[ "$reply" == *"enrollment refused"* ]] && break
  sleep "${PAUSE:-10}"
done
[[ "$reply" == *"enrollment refused"* ]] ||
  fail "Agents can't reach the hub. Check the Access application for the path 'agent': it needs a Bypass policy."

# People must be sent to the Access login, for the page and the API.
for path in / /api/state; do
  result=$(curl -sS --max-time 10 -o /dev/null -w '%{http_code} %{redirect_url}' "$base$path")
  [[ "$result" == "302 $issuer/"* ]] ||
    fail "$path did not send a visitor to the Access login (got: $result). Check the Access application for the hostname."
done
echo "The hub answers agents, and its page is behind login."
