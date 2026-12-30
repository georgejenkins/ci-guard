#!/usr/bin/env bash
# Builds dist/, which the action runs. With --check, only checks that the
# committed dist/ matches the source.
set -euo pipefail
cd "$(dirname "$0")/.."

name=ci-guard-agent-linux-amd64
tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT
mkdir "$tmp/dist" "$tmp/agent"

npm --prefix action run --silent build -- --outDir "$tmp/dist"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w' -o "$tmp/agent/$name" ./cmd/ci-guard-agent
(cd "$tmp/agent" && sha256sum "$name" | cut -d' ' -f1) > "$tmp/dist/$name.sha256"

if [[ "${1:-}" != --check ]]; then
  mkdir -p dist
  cp "$tmp"/dist/* dist/
  gzip -9 -n -c "$tmp/agent/$name" > "dist/$name.gz"
  exit
fi

# Compression can differ between gzip versions, so compare the contents.
gunzip -c "dist/$name.gz" > "$tmp/agent/committed"
if ! cmp "$tmp/agent/$name" "$tmp/agent/committed" || ! diff -r --exclude="$name.gz" "$tmp/dist" dist; then
  echo "dist/ doesn't match the source. Run scripts/build-dist.sh and commit the result." >&2
  exit 1
fi
echo "dist/ matches the source."
