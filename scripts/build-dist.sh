#!/usr/bin/env bash
# Builds dist/, which the action runs. It isn't in the repository.
set -euo pipefail
cd "$(dirname "$0")/.."

name=ci-guard-agent-linux-amd64
tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT
mkdir "$tmp/dist"

npm --prefix action ci --ignore-scripts --no-audit --no-fund
npm --prefix action run --silent build -- --outDir "$tmp/dist"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w' -o "$tmp/$name" ./cmd/ci-guard-agent
(cd "$tmp" && sha256sum "$name" | cut -d' ' -f1) > "$tmp/dist/$name.sha256"
gzip -9 -n -c "$tmp/$name" > "$tmp/dist/$name.gz"

# Leave no file of an earlier build behind.
rm -rf dist
cp -r "$tmp/dist" dist
