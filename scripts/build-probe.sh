#!/usr/bin/env bash
# Compiles the kernel part of tlsview. With --check, only checks that the
# committed file matches the source. It needs clang and llvm-strip 18, which
# Ubuntu 24.04 has.
set -euo pipefail
cd "$(dirname "$0")/../internal/tlsview/bpf"

tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT
clang-18 -O2 -g -Wall -Werror -target bpf -D__x86_64__ -I/usr/include/x86_64-linux-gnu -fdebug-compilation-dir=. -c probe.c -o "$tmp/probe.o"
llvm-strip-18 -g "$tmp/probe.o"

if [[ "${1:-}" != --check ]]; then
  cp "$tmp/probe.o" probe.o
  exit
fi
if ! cmp "$tmp/probe.o" probe.o; then
  echo "probe.o doesn't match the source. Run scripts/build-probe.sh and commit the result." >&2
  exit 1
fi
echo "probe.o matches the source."
