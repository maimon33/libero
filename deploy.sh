#!/usr/bin/env bash
# ops-agent deploy helper.
#
#   ./deploy.sh up                 build + start with Docker on this machine (Linux or Mac)
#   ./deploy.sh down | restart | logs | status
#   ./deploy.sh remote user@host   copy this folder to a server over SSH and start it there
#   ./deploy.sh push               build multi-arch image and push it to $IMAGE
#   ./deploy.sh k8s                deploy into the current kubectl cluster (needs `push` first)
#   ./deploy.sh k8s-delete
#
# Settings (env vars):
#   TARGET=core|k8s|full   image flavour (default core; k8s deploy uses k8s)
#   IMAGE=...              image name (default ops-agent:latest; use a registry for k8s)
#   HOST_ACCESS=0          on Linux, don't give the container access to the host
#   NAMESPACE=ops-agent    k8s namespace
#   K8S_CONFIG=config.k8s.yaml
set -euo pipefail
cd "$(dirname "$0")"

TARGET="${TARGET:-core}"
IMAGE="${IMAGE:-ops-agent:latest}"
NAMESPACE="${NAMESPACE:-ops-agent}"
K8S_CONFIG="${K8S_CONFIG:-config.k8s.yaml}"
export TARGET IMAGE

say()  { printf '\033[1m==> %s\033[0m\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
need() { [ -f "$1" ] || die "missing $1. $2"; }

compose() {
  local files=(-f docker-compose.yml)
  if [ "$(uname -s)" = "Linux" ] && [ "${HOST_ACCESS:-1}" = "1" ]; then
    files+=(-f docker-compose.host.yml)
  fi
  docker compose "${files[@]}" "$@"
}

up() {
  need .env "Run: cp .env.example .env and fill it in."
  need config.yaml "It sets chat, users and targets."
  mkdir -p state keys
  if [ "$(uname -s)" != "Linux" ] && grep -qE '^\s*host:\s*true' config.yaml; then
    say "Note: on Mac, 'host: true' targets the Docker VM, not your Mac. Use ssh/ssm/k8s targets instead."
  fi
  say "Building ($TARGET) and starting"
  compose up -d --build
  sleep 3
  compose logs --tail 20
}

remote() {
  local host="${1:-}" dir="${2:-/opt/ops-agent}"
  [ -n "$host" ] || die "usage: ./deploy.sh remote user@host [dir]"
  need .env "Fill it in before deploying."
  say "Copying to $host:$dir"
  ssh "$host" "mkdir -p '$dir'"
  COPYFILE_DISABLE=1 tar czf - --exclude=state --exclude=.git --exclude='*.zip' . \
    | ssh "$host" "tar xzf - -C '$dir'"
  say "Starting on $host"
  ssh -t "$host" "cd '$dir' && TARGET='$TARGET' IMAGE='$IMAGE' ./deploy.sh up"
}

push() {
  [ "$IMAGE" != "ops-agent:latest" ] || die "set IMAGE to a registry path, e.g. IMAGE=ghcr.io/you/ops-agent:0.2"
  say "Building $IMAGE ($TARGET) for amd64 + arm64 and pushing"
  docker buildx build --platform linux/amd64,linux/arm64 --target "$TARGET" -t "$IMAGE" --push .
}

k8s() {
  need .env "The agent's secrets go into a k8s Secret from this file."
  need "$K8S_CONFIG" "Copy config.k8s.yaml and edit it."
  [ "$IMAGE" != "ops-agent:latest" ] || die "set IMAGE to the image you pushed (TARGET=k8s ./deploy.sh push)"
  say "Deploying to $(kubectl config current-context), namespace $NAMESPACE"
  kubectl get namespace "$NAMESPACE" >/dev/null 2>&1 || kubectl create namespace "$NAMESPACE"
  kubectl -n "$NAMESPACE" create secret generic ops-agent-env --from-env-file=.env \
    --dry-run=client -o yaml | kubectl apply -f -
  kubectl -n "$NAMESPACE" create configmap ops-agent-config --from-file=config.yaml="$K8S_CONFIG" \
    --dry-run=client -o yaml | kubectl apply -f -
  sed -e "s|IMAGE_PLACEHOLDER|$IMAGE|g" -e "s|NAMESPACE_PLACEHOLDER|$NAMESPACE|g" k8s/ops-agent.yaml \
    | kubectl apply -f -
  kubectl -n "$NAMESPACE" rollout restart deployment/ops-agent
  kubectl -n "$NAMESPACE" rollout status deployment/ops-agent --timeout=120s
  kubectl -n "$NAMESPACE" logs deployment/ops-agent --tail 20
}

k8s_delete() {
  sed -e "s|IMAGE_PLACEHOLDER|x|g" -e "s|NAMESPACE_PLACEHOLDER|$NAMESPACE|g" k8s/ops-agent.yaml \
    | kubectl delete --ignore-not-found -f -
  kubectl delete namespace "$NAMESPACE" --ignore-not-found
}

case "${1:-}" in
  up)         up ;;
  down)       compose down ;;
  restart)    compose restart ;;
  logs)       compose logs -f --tail 100 ;;
  status)     compose ps ;;
  remote)     shift; remote "$@" ;;
  push)       push ;;
  k8s)        k8s ;;
  k8s-delete) k8s_delete ;;
  *)          sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
