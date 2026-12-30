#!/usr/bin/env bash
# Usage: start.sh CONFIG [FOLDER]
# Runs the setup hook of a release whose config.json is CONFIG and whose policy
# files are those in FOLDER. A real workflow uses a released action instead,
# but then these files can't be chosen here.
set -euo pipefail
cd "$(dirname "$0")/.."
release="$RUNNER_TEMP/release"
mkdir -p "$release"
cp -r action.yml dist "$release/"
if [ $# -gt 1 ]; then cp "$2"/*.yml "$release/"; fi
printf '%s\n' "$1" > "$release/config.json"
env "INPUT_GITHUB-TOKEN=$TOKEN" node "$release/dist/pre.js"
