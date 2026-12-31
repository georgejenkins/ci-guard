#!/usr/bin/env bash
# Usage: release.sh v1.2.3
# Makes a commit that adds dist/, as built before, to the current one, and tags
# it. No branch has that commit, and the work tree stays as it is. Prints its ID.
set -euo pipefail
cd "$(dirname "$0")/.."
version="${1:-}"
fail() { echo "release.sh: $1" >&2; exit 1; }

[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "the version must look like v1.2.3"
if git rev-parse -q --verify "refs/tags/$version" > /dev/null; then fail "$version already exists"; fi
agent=dist/ci-guard-agent-linux-amd64
for file in dist/{pre,main,post}.js "$agent.gz" "$agent.sha256"; do
  [ -s "$file" ] || fail "$file is missing. Run scripts/build-dist.sh first"
done
[ "$(gzip -dc "$agent.gz" | sha256sum | cut -d' ' -f1)" = "$(cat "$agent.sha256")" ] || fail "the agent's SHA-256 is wrong"

tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT
export GIT_INDEX_FILE="$tmp/index"
git read-tree HEAD
git add --force dist
commit=$(git commit-tree "$(git write-tree)" -p HEAD -m "$version")
git tag "$version" "$commit"
echo "$commit"
