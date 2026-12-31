---
title: Alerts
parent: Reference
nav_order: 2
---

# Alerts

Alerts show in the job summary, whatever the mode is. With a policy server, they are also in the server's log and history. Those marked **high** also show as a warning on the run's page, because builds have hardly any good reason to do this.

## From a job

| Alert | | Meaning | In enforce mode |
| --- | --- | --- | --- |
| `runner-memory-access` | high | A process opened the memory of the GitHub runner, which holds the job's secrets. | Blocked by `protect-secrets` |
| `tampering` | high | Something stopped ci-guard or tried to, tried to read its memory, or wrote to the runner's log, from which ci-guard learns the names of steps. | Blocked for steps by `protect-secrets`, and by `protect-actions` for the log |
| `ebpf-load` | high | A program was loaded into the kernel. | Blocked by `protect-secrets` for steps |
| `kernel-module-load` | high | A kernel module or another kernel was loaded. | Blocked by `protect-secrets` for steps |
| `process-memory-access` | | A process attached to another process, as debuggers do. | Not blocked |
| `credential-access` | | A process opened an SSH key, cloud credentials or the runner's own credentials. | Only the runner's own are blocked |
| `raw-socket` | | A process opened a raw or packet socket. | Not blocked, but the firewall refuses what it sends |
| `root-gained` | high | A step's process that is root started a program, although the policy doesn't allow `sudo`. It has found a way around the lock-down. Only in enforce mode. | Not blocked, but the network stays limited |
| `action-changed` | | A step changed an action that the runner had downloaded, or one of the runner's programs. Later steps use both. | Blocked by `protect-actions` |
| `source-changed` | | A file from the repository changed after its checkout. Only with [`source-integrity`](#changed-source-files). | Not blocked |
| `new-destination` | | A step went somewhere that [earlier runs](../concepts/how-it-works.md#known-destinations) of its workflow didn't. Only with a policy server. | Only if the policy doesn't list the host |
| `new-program` | | A step or a container started a program that [earlier runs](../concepts/how-it-works.md#known-programs) of its workflow didn't. Only with a policy server. | Not blocked |

"(blocked)" after an alert means that the attempt failed. The alert also shows which programs led to it, such as `npm › sh › curl`. All of these names can be used under `kill_on`.

`credential-access` covers:

- `~/.ssh/id_rsa`, `id_ecdsa` and `id_ed25519`
- `~/.aws/credentials`
- The token files of the Azure CLI and of `gcloud`
- `~/.kube/config`

In a container, what `protect-secrets` covers is reported and mostly not blocked, because containers don't descend from the runner. The [Docker filter](enforce-mode.md#containers) keeps a container from most of them.

## From the policy server

Nothing inside a job can take these back.

| Alert | Meaning |
| --- | --- |
| `agent-silent` | There was no report from the job's agent for 35 seconds, and GitHub says that the job still runs. |
| `monitoring-stopped` | The agent says that it no longer sees what steps do. |
| `never-checked-in` | A job ran for 5 minutes, or to its end, without asking for its policy. This needs [the GitHub App's webhook](../guides/policy-server.md#notice-jobs-that-skip-ci-guard). |

`agent-silent` needs a GitHub App. Without one, the server can't tell a job that ended from one whose agent was stopped.

## Changed source files

With `source-integrity` under `tetragon`, `source-changed` says which program changed a file that git had checked out. Formatters and code generators have good reasons to do that, so check whether the program and the file fit together.

- It covers every work tree that git fills in the job's workspace after ci-guard started, and submodules. Files that git doesn't track don't count. Neither do changes that git makes in the step that checked them out.
- Naming the program starts a few seconds after the checkout and covers up to 10,000 files and folders. Other changes are found by comparing the files with git's index every 30 seconds and at the end. Such an alert has no program.
- A program that changes many files gets 20 alerts, and then one that says "more files". The same goes for `action-changed`.
