# Security

## Report a vulnerability

Please don't open a public issue. [Report it privately on GitHub](https://github.com/georgejenkins/ci-guard/security/advisories/new) instead, with:

- the version of ci-guard, and the runner's image
- the policy and the workflow, or the smallest ones that show the problem
- what happened, and what you expected

Remove secrets from logs and job summaries first.

## What counts

A way for a step, a pull request or a job to break something under [What holds](docs/concepts/security-model.md#what-holds) is a vulnerability. So is a way to make the policy server accept a job or a report that it shouldn't.

[What it can't stop](docs/concepts/security-model.md#what-it-cant-stop) lists the limits that are known. A new way around one of those is still worth a report.

## Supported versions

Only the [latest release](https://github.com/georgejenkins/ci-guard/releases/latest) gets fixes.

## Check a release

Workflows use a release by the ID of its commit. Every file in a release's `dist/` also has an [attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations), which says that this repository's `release` workflow built it. Check all of them in a clone of the release, with its version instead of `v1.2.3`:

```console
$ git clone --depth 1 --branch v1.2.3 https://github.com/georgejenkins/ci-guard
$ cd ci-guard
$ for file in dist/*; do
    gh attestation verify "$file" --repo georgejenkins/ci-guard \
      --signer-workflow georgejenkins/ci-guard/.github/workflows/release.yml || echo "Not verified: $file"
  done
$ git rev-parse HEAD
```

If no line says "Not verified", use the commit ID that the last command prints. The attestations don't cover `action.yml` and `config.json`. Both are short, so read them.

The build is reproducible too. With [Go and Node.js](CONTRIBUTING.md), this builds the files again from the release's own source, and lists those that differ:

```console
$ scripts/build-dist.sh && git diff --stat --exit-code dist
```
