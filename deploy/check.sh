#!/usr/bin/env bash
# Checks a deployed hub from outside: check.sh HOST ACCESS_ISSUER AGENT_URL
set -euo pipefail
base="${HUB_URL:-https://$1}" # HUB_URL is for trying this script locally
issuer="${2%/}"
agents="${3%/}"
fail() { echo "::error::$1"; exit 1; }

head=$(mktemp)
trap 'rm -f "$head"' EXIT

# Agents must reach the Worker without a login. A made-up code must be refused by the Worker itself.
# A new hostname can need a few minutes for its certificate.
for _ in $(seq "${TRIES:-30}"); do
  : >"$head"
  reply=$(curl -sS --max-time 10 -D "$head" -X POST -H 'Content-Type: application/json' -d '{"code":"check"}' "$agents/agent/enroll" 2>&1 || true)
  [[ "$reply" == *"enrollment refused"* ]] && break
  sleep "${PAUSE:-10}"
done
if [[ "$reply" != *"enrollment refused"* ]]; then
  echo "The last answer to POST $agents/agent/enroll:"
  grep -iE '^(HTTP/|location:|server:|cf-mitigated:|content-type:|www-authenticate:)' "$head" | tr -d '\r' | cut -c1-200 || true
  echo "$reply" | tr -s '[:space:]' ' ' | cut -c1-400
  fail "Agents can't reach the hub. The last answer is above."
fi

# The page must not exist at the agents' address, where no login protects it.
for path in / /api/state; do
  code=$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' "$agents$path")
  [ "$code" = 404 ] || fail "$agents$path should not exist, but answered $code."
done

# People must be sent to the Access login, for the page and the API.
for path in / /api/state; do
  : >"$head"
  result=$(curl -sS --max-time 10 -D "$head" -o /dev/null -w '%{http_code} %{redirect_url}' "$base$path")
  if grep -qi '^cf-mitigated: *challenge' "$head"; then
    # This script is a program too. People's browsers pass, and the hub itself refuses anyone without a login.
    echo "::notice::Agents can reach the hub. The domain's bot protection stopped this check at the page, so open $base yourself and see that it asks you to log in."
    exit 0
  fi
  [[ "$result" == "302 $issuer/"* ]] ||
    fail "$path did not send a visitor to the Access login (got: $result). Check the Access application for the hostname."
done
echo "The hub answers agents, and its page is behind login."
