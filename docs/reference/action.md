---
title: Action
parent: Reference
nav_order: 7
---

# Action

## Inputs

| Input | Value |
| --- | --- |
| `github-token` | The job's own token, which is the default. The agent uses it to read the repository's own policy, and public lists from GitHub. |
| `ticket` | What the workflow's [guard job](../guides/policy-server.md#5-add-a-guard-job-to-each-workflow) got for this job. Only for a policy server. |
| `check-run-id` | The number that GitHub gave the job, which is the default. It goes to the policy server with the ticket. Don't set it. |

There are no inputs for the mode, the policy or the server, because a workflow could then loosen its own rules. A ticket is for one job, and the policy server chooses the policy.

## Files

These sit in the action's own repository. See [Make your own copy of the action](../guides/your-copy.md).

| File | Content |
| --- | --- |
| `config.json` | The settings below |
| `settings.yml` | [Settings for every job](policy-file.md#settings-for-every-job) without a ticket, and for every job without a server |
| `maximum-policy.yml` | The most that a repository can allow itself, in standalone mode |
| `.github/workflows/identify.yml` | What guard jobs call, with a policy server. It has the server's address too. |

| Setting in `config.json` | Value | Default |
| --- | --- | --- |
| `server` | The policy server's address, or `""`. It must start with `https://`. | Required |
| `standalone` | `true` for [standalone mode](../guides/standalone.md). It can't be combined with a server. | `false` |
| `github_firewall` | `true` if jobs in enforce mode must also use [GitHub's own firewall](../guides/github-firewall.md) | `false` |

## Permissions

| Permission | Needed for |
| --- | --- |
| `id-token: write` | The [guard job](../guides/policy-server.md#5-add-a-guard-job-to-each-workflow), with a policy server. Other jobs need it only if they log in somewhere with their identity. |
| `contents: read` | Reading [the repository's own policy](../guides/repository-policy.md) without a policy server, unless the repository is public. Also for GitHub's own firewall. |

With a policy server, a job that has `id-token: write` and no `ticket` uses an identity token of its own. Only a policy with [`job_workflow_ref`](policy-file.md#match) needs that. With neither, the job gets the [strict default](policy-file.md#the-strict-default).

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


What else changes depends on the policy:

| | Monitor mode | Monitor mode with a [blocklist](policy-file.md#settings-for-every-job) | Monitor mode with [`tls_visibility`](policy-file.md#tls_visibility) | Enforce mode |
| --- | --- | --- | --- | --- |
| Web traffic goes through the proxy | No | Yes | Yes | Yes |
| The proxy decrypts | Nothing | Nothing | The hosts that `tls_visibility` covers | The hosts that the policy limits |
| ci-guard's certificate is in the system's list | No | No | Yes | Yes |
| Variables that later steps get | None | None | `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE` | The same, and `BUILDX_BUILDER` if the policy allows image builds |

In a job with `container:`, the list is that of the container, and steps also get `CURL_CA_BUNDLE` and `GIT_SSL_CAINFO`. [Enforce mode](enforce-mode.md) lists its other changes.
