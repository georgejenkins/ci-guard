#!/usr/bin/env bash
# Runs the step of examples/server/identify.yml, with this job's policy server.
set -euo pipefail
sed '1,/^        run: |$/d; s/^ \{10\}//' "$(dirname "$0")/../examples/server/identify.yml" > "$RUNNER_TEMP/identify"
SERVER="${SERVER:-https://localhost:8443}" exec bash --noprofile --norc -eo pipefail "$RUNNER_TEMP/identify"
