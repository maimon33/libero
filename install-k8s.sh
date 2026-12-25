#!/bin/sh
# Installs or updates the Libero agent in the cluster that kubectl points to.
#   curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/install-k8s.sh | sh -s -- HUB [code]
# The page fills in HUB: the address for agents, https://libero-hub.<account>.workers.dev
set -eu

main() {
  hub="${1:-}"
  code="${2:-}" # from the page. It works once, and the agent still needs your approval.
  from="${LIBERO_RELEASE:-https://github.com/maimon33/libero/releases/latest/download}"
  command -v kubectl >/dev/null || die "kubectl is not installed"
  echo "$hub" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]+)?$' || die "the agents' address from the page, such as https://libero-hub.YOUR-ACCOUNT.workers.dev"

  printf 'Install into the cluster "%s"? [y/N] ' "$(kubectl config current-context)" >/dev/tty
  read -r answer </dev/tty
  case "$answer" in y | Y | yes) ;; *) die "stopped" ;; esac
  if [ -z "$code" ]; then
    printf 'Enrollment code from the page (empty to keep the current identity): ' >/dev/tty
    read -r code </dev/tty
  fi

  manifest=$(curl -fsSL "$from/liberod-k8s.yaml" | sed "s|__HUB__|$hub|")
  kubectl get namespace libero >/dev/null 2>&1 || kubectl create namespace libero
  if [ -n "$code" ]; then
    echo "$code" | grep -Eq '^[A-Za-z0-9_-]+$' || die "that is not a code"
    # Through stdin, because other users can see arguments.
    kubectl apply -f - <<YAML
apiVersion: v1
kind: Secret
metadata: { name: liberod-identity, namespace: libero }
stringData: { code: "$code" }
YAML
  fi
  echo "$manifest" | kubectl apply -f -
  kubectl -n libero rollout restart deployment/liberod
  kubectl -n libero rollout status deployment/liberod --timeout=120s
  sleep 5
  kubectl -n libero logs deployment/liberod --tail=5
  echo "Check that the page shows the same fingerprint, then approve it and give it the Kubernetes watcher job."
}

die() {
  echo "error: $1" >&2
  exit 1
}

main "$@"
