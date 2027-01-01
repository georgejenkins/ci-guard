---
title: Home
nav_order: 1
---

# ci-guard

ci-guard shows what each step of a GitHub Actions job connects to and does. In enforce mode, it blocks everything that the job's policy doesn't allow.

[Monitor your first job](get-started.md){: .btn .btn-primary .mr-2 }
[How it works](concepts/how-it-works.md){: .btn }

## Why

A build runs actions, packages and tools that nobody on your team wrote, beside your secrets. Attackers have used that to steal credentials, through [tj-actions, Trivy, npm packages and others](why.md#real-attacks). ci-guard shows where such code connects, and in enforce mode keeps it from sending your secrets to hosts that you didn't allow. [Why ci-guard](why.md) lists what it helps with, and which attacks it stops.

## What it does

| | Monitor mode | Enforce mode |
| --- | --- | --- |
| Connections, DNS lookups, programs and risky actions | Listed for each step in the job summary | The same |
| Methods and paths of encrypted requests | Listed, if the policy [asks for it](reference/policy-file.md#tls_visibility) | Checked for the hosts that the policy limits |
| Hosts that the policy doesn't list | Listed | Blocked |
| Reading the runner's secrets, changing downloaded actions, programs that hide | An alert | Blocked, with an alert |
| Programs and parts of the kernel that the policy rules out | An alert | Blocked, with an alert |
| `sudo` | Unchanged | Doesn't work, unless the policy allows it |
| Docker | Unchanged | Filtered: image builds work, and containers only if the policy allows them |
| ci-guard itself fails | The job gets a warning | The job fails, and its network closes |

## Choose a setup

| Setup | Who decides what a job can reach | What you need |
| --- | --- | --- |
| **A policy in the repository** | Whoever can push to its default branch. Without the file, ci-guard only monitors. | [One line in a workflow](get-started.md) and [a file](guides/repository-policy.md) |
| **With a policy server** | The platform team. A repository can only tighten its own rules. | [Your own copy of the action](guides/your-copy.md), [a server and a GitHub App](guides/policy-server.md) |
| **Standalone** | Each repository, up to a maximum that you set | [Your own copy of the action](guides/standalone.md) |

In each of these, [every job can have its own rules](guides/repository-policy.md#give-jobs-their-own-rules).

Only the policy server keeps a history of events, raises alerts when a workflow goes somewhere new or starts a new program, and notices jobs that run without ci-guard.

[Examples](examples/index.md) shows each of these with a policy, a step, and what comes of it.

## Find what you need

- **You write workflows:** [monitor a job](get-started.md), [write a policy for your repository](guides/repository-policy.md), [get a workflow ready for enforce mode](guides/enforce.md), copy [the recipe for your tools](recipes/index.md), or look up [an error message](troubleshooting.md).
- **You run CI for others:** [set up the policy server](guides/policy-server.md), then read the [policy file reference](reference/policy-file.md).
- **You review security:** start with [the attacks it protects against](why.md#attacks-it-protects-against), [what holds and what doesn't](concepts/security-model.md) and [what happens when a part fails](concepts/failures.md). [SECURITY.md](https://github.com/georgejenkins/ci-guard/blob/HEAD/SECURITY.md) says how to check a release and how to report a vulnerability.
- **You want to know how it is built:** [Architecture](architecture/index.md) describes the parts, and how they intercept what a job does.

## Before you start

- It runs on GitHub-hosted Ubuntu 24.04 and 26.04 runners with x64 processors. Other runners get a warning and no monitoring.
- On those runners the rules run inside the VM. [The security model](concepts/security-model.md) explains what that means for valuable secrets.
- These pages describe the [latest release](https://github.com/georgejenkins/ci-guard/releases/latest). Use it in your workflows, in your copy of the action and for the policy server.
