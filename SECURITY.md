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

Workflows use a release by the ID of its commit. Each release after `v0.5.0` also has an attestation, which says that this repository's `release` workflow built the files in `dist/`. In a clone of the release, this checks the agent:

```console
$ gh attestation verify dist/ci-guard-agent-linux-amd64.gz --repo georgejenkins/ci-guard \
    --signer-workflow georgejenkins/ci-guard/.github/workflows/release.yml
```

The build is reproducible too: `scripts/build-dist.sh` makes the same files from the same commit.
