#!/bin/sh
# Builds the Linux agent into dist/, one folder per CPU type, each ready to copy to a machine.
set -eu
cd "$(dirname "$0")/.."
version=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
for arch in amd64 arm64; do
  out="$PWD/dist/linux-$arch"
  mkdir -p "$out"
  (cd agent && CGO_ENABLED=0 GOOS=linux GOARCH=$arch \
    go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$out/liberod" .)
  cp deploy/install.sh deploy/liberod.service deploy/policy.json "$out/"
  echo "built $out"
done
