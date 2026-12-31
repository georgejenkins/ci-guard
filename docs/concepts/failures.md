---
title: When something fails
parent: Concepts
nav_order: 3
---

# When something fails

In enforce mode, a failure of ci-guard fails the job. In monitor mode the job goes on with a warning. Once your copy of the action has a policy server, or is in standalone mode, a job whose policy can't be read counts as one to enforce.

## Inside a job

| What stops | Effect in enforce mode |
| --- | --- |
| Setup | Steps lose `sudo`, the network closes, and the job fails. |
| The gateway | The network is closed until the gateway is back, which takes less than a second. The job fails at the end. |
| The agent or Tetragon | What Tetragon blocks stays blocked. Within 40 seconds, the network closes. The job fails at the end. |
| The firewall's rules | The agent notices within seconds and raises `tampering`. The job fails at the end. |

A closed network still lets GitHub's runner report the result.

In monitor mode, the kernel removes the redirects when the gateway stops. Lookups then go straight to their servers again, and the summary says what is missing.

The end of the job is checked by a part of the action that runs as the job's own user. A step can tamper with that part, but not with the network rules or the policy server.

## Outside the job

| What is down | Running jobs | New jobs |
| --- | --- | --- |
| Policy server | Keep their policy. The agent sends its events later. If the server isn't back at the end, the summary says how many are lost. The server gets no reports, so it raises no alerts. | The agent tries for 60 seconds. Then the job fails, with its network closed. |
| GitHub's API | Keep their policy | The same as above |
| The policy repository | Keep their policy | Use the last good policies, which the server keeps |
| `github.com`, where Tetragon is downloaded from | Not affected | Fail at setup. With neither a policy server nor standalone mode, they run without monitoring. |

## How to run the server so that jobs keep working

- Watch `GET /healthz` and restart the server if it doesn't answer `ok`.
- Keep `--data` on a disk that survives a restart. A job that was running then keeps its policy and its key.
- Watch the log for refused policy sets. The server goes on with the last good one, so jobs keep working while a mistake in a policy file goes unnoticed.
- If the server is down for longer, jobs can go on without it only if you set `server` in `config.json` to `""` and change the commit in the workflows. They then only monitor.
