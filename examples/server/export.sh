#!/usr/bin/env bash
# Sends what jobs did in the last 70 minutes to a SIEM that takes JSON lines.
# Run it every hour. An entry can come twice, so use check_run_id, run_attempt
# and id together as its key.
#
# Usage: SIEM_URL=https://siem.example.com/ingest SIEM_TOKEN=... export.sh [--alerts]
set -euo pipefail
docker compose exec -T server /ci-guard events --data /data --since 70m "$@" |
  curl --fail --silent --show-error --data-binary @- \
    --header "Content-Type: application/x-ndjson" --header @<(printf 'Authorization: Bearer %s\n' "$SIEM_TOKEN") \
    "$SIEM_URL"
