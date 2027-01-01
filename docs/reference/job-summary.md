---
title: Job summary and report
parent: Reference
nav_order: 3
---

# Job summary and report

At the end of a job, ci-guard adds **ci-guard: network activity** to the job's summary. The same data is available as JSON while the job runs.

## Parts of the summary

| Part | What it has |
| --- | --- |
| First lines | The mode, how much was blocked, and the policy with its version |
| This report is incomplete | What may be missing, and why |
| Alerts | [Risky actions](alerts.md), with the step and the programs that led to them |
| Alerts that the policy expects | Those under [`expected_alerts`](policy-file.md#expected_alerts), with the reason. The number at the top doesn't include them. |
| Blocked | What was refused, and the reason |
| Allowed, but failed | Requests that the policy allows but that didn't work, for example because the host doesn't exist |
| Connections, or requests, that enforce mode would block | Only in monitor mode with a policy. Requests need [`tls_visibility`](policy-file.md#tls_visibility). |
| Connections by step | TCP, UDP and ICMP over IPv4 and IPv6, from steps, containers, image pulls and image builds |
| Requests by step | The method, host and path of each request, in monitor mode with [`tls_visibility`](policy-file.md#tls_visibility). Those that can send data come first. |
| Connections that stayed encrypted | Those whose requests couldn't be read, with the reason |
| Programs by step | [Every program](#programs) that a step or a container started, and how often. Those that aren't part of the system come first. |
| Names outside the policy | Only in monitor mode with a policy |
| Names looked up without a connection | A lookup can carry data by itself, so check any that look unusual |
| GitHub runner and VM services | Connections that no step made |
| What this report covers | When monitoring started, and what the report leaves out |

A step marked "(likely)" was matched by time and not by its processes.

## What it leaves out

- Anything before its setup runs: job setup, starting service containers, building container actions, and the setup of actions listed before it.
- Connections to `127.0.0.1`.
- Lookups that a program encrypts, such as DNS over HTTPS. The connection itself is listed.
- Connections that fail before a packet is sent, for example because there is no route.
- In monitor mode without [`tls_visibility`](policy-file.md#tls_visibility), connections to `api.github.com` on some hosted runners. GitHub's DNS server on the VM leads to a proxy there, and connections inside the VM are left out. The lookup is listed, and the end of the summary [says so](#names-that-lead-to-the-vm-itself). With `tls_visibility`, ci-guard gives programs the real address, as in enforce mode. Up to `v0.5.1`, these connections are missing with `tls_visibility` too, and the summary doesn't say so.
- Entries beyond a limit. The first lines of the summary then say that [the report is incomplete](../troubleshooting.md#the-report-is-incomplete). For alerts, the limit is [5,000 different ones](alerts.md#very-many-alerts).

In monitor mode without a policy, the hostname beside an address is one that the same program or step looked up. Many names can share an address, and a program can connect for a different one, so it isn't proof.

## Programs

The record has each program's real path, what started it, how often, and the first time. A script counts, and so does the interpreter that runs it. The arguments aren't recorded. A program that didn't start because it was blocked is only in the alerts.

So that a path is the same in each run, versions, commit IDs and random names in it become `*`:

| Program | In the record |
| --- | --- |
| `/opt/hostedtoolcache/node/24.11.0/x64/bin/node` | `/opt/hostedtoolcache/node/*/x64/bin/node` |
| `/tmp/go-build2517291/b001/exe/main` | `/tmp/go-build*/b*/exe/main` |

A job's record has at most 5,000 entries. If that isn't enough, the summary says that some are missing.

A program that a step loads into a process that already runs, such as a script that `node` reads by itself, isn't started and so isn't listed.

## Privacy

Environment variables, request headers, bodies and query strings are never collected. ci-guard reads what steps write to `GITHUB_ENV` to find [risky settings](alerts.md#risky-settings), and keeps only the names of those. Secrets in program arguments are removed on the runner, before anything is kept or sent.

{: .warning }
> Some secrets can't be recognized: a short one passed as a plain argument, such as `./deploy.sh hunter2`, about half of the random keys with 16 characters, and 1 in 450 of those with 20. With 32 characters it is fewer than 1 in 10,000. Pass secrets in variables or files.

## The report as JSON

The agent serves these on the socket `/run/ci-guard/agent.sock`. Any process in the job can read them, and none can change anything through them.

| Address | Content |
| --- | --- |
| `http://agent/report` | Everything so far, as JSON |
| `http://agent/summary` | The summary, as Markdown |
| `http://agent/health` | The state, the policy, and problems so far |

```yaml
- run: curl -s --unix-socket /run/ci-guard/agent.sock http://agent/report > report.json
```

| Field | Content |
| --- | --- |
| `version` | `1` |
| `mode` | `monitor` or `enforce` |
| `policy` | `name`, `version` and `mode` of the central policy, and `reason` if the strict default applies or the mode differs from the policy's. Without a policy server, `name` is `.github/ci-policy.yml` and `version` the commit that it is from. With one, `local` is that commit, and `not_applied` what the file asked for in vain. `entry` is the entry under [`jobs`](policy-file.md#jobs) that covers the job. `advisory` says why a step could switch the rules off, if one can. It is `null` without a policy. |
| `baseline` | How the job compares with earlier runs: `runs`, `needed`, `new`, `program_runs` and `new_programs`. It is `null` without a policy server. |
| `started`, `finished` | When monitoring started, and when the report was made |
| `gaps` | What may be missing, as sentences |
| `steps` | `index`, `name` and `start` of each step |
| `connections` | `protocol`, `address`, `port`, `hosts`, `internal`, `blocked`, `count`, `first` |
| `lookups` | `name`, `types`, `result`, `found`, `inside`, `allowed`, `blocked`, `count`, `first` |
| `requests` | `host`, `address`, `port`, `method`, `path`, `blocked`, `reason`, `unread`, `count`, `first`. `method` and `path` are only there if the request was read, and `unread` says why it wasn't although the policy asks for it. |
| `programs` | `started_by`, `count`, `first` |
| `alerts` | `name`, `chain`, `high`, `detail`, `blocked`, `count`, `first` |
| `expected_alerts` | The same, and `expected` with the policy's reason. `alerts` doesn't have these. |

Entries of the last six also have:

| Field | Content |
| --- | --- |
| `steps` | The numbers of the steps that could be responsible |
| `source` | `step`, `container`, `docker`, `runner` or `system` |
| `method` | How the step was found: `process`, `client` (it was talking to Docker) or `time` |
| `program`, `args` | The program, and its arguments without secrets. Under `programs` there are no arguments. |
| `container`, `image` | The container, if there was one |

With [`tls_visibility`](policy-file.md#tls_visibility), this prints the requests that can send data:

```console
$ jq -r '.requests[] | select(.method | IN("GET", "HEAD", null) | not) | [.program, .method, .host + .path] | @tsv' report.json
/usr/bin/gh	POST	api.github.com/gists
/usr/bin/curl	POST	upload.example.com/files
```

### Names that lead to the VM itself

In `lookups`, `inside` is `true` if the program was told that the name is the VM itself, such as `127.0.0.2`. Connections to it are then left out. Versions up to `v0.5.1` don't have this field. On hosted runners where GitHub has its own proxy for `api.github.com`, it looks like this without `tls_visibility`:

```json
{"steps":[1],"source":"step","method":"process","program":"/usr/bin/gh","name":"api.github.com","types":["A"],"result":"NOERROR","found":true,"inside":true,"count":1,"first":"2026-12-31T02:27:11Z","allowed":null,"blocked":false}
```

**What this report covers**, at the end of the summary, then has this line:

```text
Connections to api.github.com are left out too, because a DNS server on the VM said that it is the VM itself. On some hosted runners, GitHub has a proxy for api.github.com there.
```

To see these requests, set `tls_visibility: true` in the policy.
