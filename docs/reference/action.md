---
title: Action
parent: Reference
nav_order: 7
---

# Action

## Input

| Input | Value |
| --- | --- |
| `github-token` | The job's own token, which is the default. The agent uses it to read the repository's own policy, and public lists from GitHub. |

There are no inputs for the mode, the policy or the server, because a workflow could then loosen its own rules.

## Files

These sit in the action's own repository. See [Make your own copy of the action](../guides/your-copy.md).

| File | Content |
| --- | --- |
| `config.json` | The settings below |
| `settings.yml` | [Settings for every job](policy-file.md#settings-for-every-job) that can't identify itself, and for every job without a server |
| `maximum-policy.yml` | The most that a repository can allow itself, in standalone mode |

| Setting in `config.json` | Value | Default |
| --- | --- | --- |
| `server` | The policy server's address, or `""`. It must start with `https://`. | Required |
| `standalone` | `true` for [standalone mode](../guides/standalone.md). It can't be combined with a server. | `false` |
| `github_firewall` | `true` if jobs in enforce mode must also use [GitHub's own firewall](../guides/github-firewall.md) | `false` |

## Permissions

| Permission | Needed for |
| --- | --- |
| `id-token: write` | Getting a policy from the server. Without it, the job gets the strict default. |
| `contents: read` | Reading [the repository's own policy](../guides/repository-policy.md) without a policy server, unless the repository is public. Also for GitHub's own firewall. |

## Runners

| Runner | |
| --- | --- |
| GitHub-hosted `ubuntu-24.04`, `ubuntu-26.04` and `ubuntu-latest`, x64 | Supported, also for jobs with `container:` |
| Arm, `ubuntu-slim`, Windows, macOS | Not supported. The job gets a warning without monitoring. With a policy server, in standalone mode, or if the repository's own policy isn't in monitor mode for every job, it fails. |

In a job with `container:`, the action can't use `sudo` on the VM. It installs the agent through a helper container that has full access to the VM, made from the job's own image and removed afterwards. The job's container has to run as root.

## What it changes in a job

In both modes, DNS queries go through ci-guard:

- Queries for `HTTPS` and `SVCB` records get an empty answer. Those records can send a client to another address or hide the name it connects to. Clients work without them.
- If a DNS server can't be reached, the program gets a "server failure" answer instead of a network error.

If there is a [blocklist](policy-file.md#settings-for-every-job), web traffic also goes through the proxy in monitor mode. Nothing is decrypted, unless the policy has [`tls_visibility`](policy-file.md#tls_visibility). Then ci-guard also adds its certificate to the system's list, and sets `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE` and `SSL_CERT_FILE` for later steps.

In enforce mode it also sets variables for later steps: `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE` and `BUILDX_BUILDER`. [Enforce mode](enforce-mode.md) lists the other changes.
