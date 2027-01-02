---
title: When something fails
parent: Concepts
nav_order: 3
---

# When something fails

In enforce mode, a failure of ci-guard fails the job. In monitor mode, and in a repository without a policy, the job goes on with a warning. If ci-guard can't find out which policy a job has, or whether it has one, the job fails. Otherwise a job could switch off the rules of later ones, for example by using up the repository's API requests.

## Inside a job

| What stops | Effect in enforce mode |
| --- | --- |
| Setup | Steps lose `sudo`, the network closes, and the job fails. |
| The gateway | The network is closed until the gateway is back, which takes less than a second. The job fails at the end. |
| The agent or Tetragon | What Tetragon blocks stays blocked. Within 40 seconds, the network closes. The job fails at the end. |
| The firewall's rules | The agent notices within seconds and raises `tampering`. The job fails at the end. |

A closed network still lets GitHub's runner report the result.

In monitor mode, the kernel removes the redirects when the gateway stops. Lookups then go straight to their servers again, and the summary says what is missing.

To detect from outside the VM that something stopped ci-guard, use a [policy server](../guides/policy-server.md) with a GitHub App.

## Outside the job

| What is down | Running jobs | New jobs |
| --- | --- | --- |
| Policy server | Keep their policy. The agent sends its events later. If the server isn't back at the end, the summary says how many are lost. The server gets no reports, so it raises no alerts. | The guard job tries six times and fails, and GitHub skips the jobs that need it. If the server stops after that, the agent tries for 60 seconds. Then the job fails, with its network closed. |
| GitHub's API | Keep their policy | The same as above |
| The policy repository | Keep their policy | Use the last good policies, which the server keeps |
| `github.com`, where Tetragon is downloaded from | Not affected | Fail at setup if their policy is, or could be, in enforce mode. Otherwise they run without monitoring. |

GitHub allows the jobs of a repository together [1,000 API requests an hour](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api). ci-guard makes two or three for each job.

## How to run the server so that jobs keep working

- Watch `GET /healthz` and restart the server if it doesn't answer `ok`.
- Keep `--data` on a disk that survives a restart. A job that was running then keeps its policy and its key.
- Watch the log for refused policy sets. The server goes on with the last good one, so jobs keep working while a mistake in a policy file goes unnoticed.
- If the server is down for longer, jobs can go on without it only if you set `server` in `config.json` to `""` and change the commit in the workflows. Only [the repository's own policy](../guides/repository-policy.md) then applies, if it has one.
