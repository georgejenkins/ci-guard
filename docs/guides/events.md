---
title: Watch alerts and events
parent: Guides
nav_order: 7
---

# Watch alerts and events

The policy server writes alerts to its log and keeps what each job did for 60 days. It sends nothing anywhere else. This guide shows how to get alerts and events into a SIEM or another tool.

## Follow alerts

The server's log is one JSON object per line on standard error. Alerts have `"msg":"alert"`:

```json
{"time":"2026-12-31T02:27:20Z","level":"WARN","msg":"alert","repository":"example-org/api","job":"1798683840","attempt":"1","run":"https://github.com/example-org/api/actions/runs/9001","alert":"runner-memory-access","from":"agent","count":1,"mode":"enforce"}
```

Send that log to your log system, and make a rule for this message. These alerts deserve a page to someone:

| Alert | Why |
| --- | --- |
| `runner-memory-access` | No build has a reason to read the runner's memory. |
| `tampering`, `agent-silent`, `monitoring-stopped` | Something may have stopped ci-guard. |
| `never-checked-in` | A job runs without ci-guard. |
| `ebpf-load`, `kernel-module-load` | A step put code into the kernel. |
| `root-gained` | A step became root in a job whose policy doesn't allow `sudo`. |

[Alerts](../reference/alerts.md) explains all of them.

An alert that is normal for your builds can go under [`expected_alerts`](../reference/policy-file.md#expected_alerts), in one policy or in `settings.yml` for every job. The log then leaves it out. `ci-guard events` still prints it, with the reason under `alert.expected`.

## Look at one job

`ci-guard events` prints what the server keeps, as one JSON object per line. The server's image has the command:

```console
$ docker exec ci-guard /ci-guard events --data /data --run 9001
$ docker exec ci-guard /ci-guard events --data /data --repository example-org/api --since 24h --alerts
```

This finds every program that reached one host:

```console
$ docker exec ci-guard /ci-guard events --data /data --since 168h \
    | jq -r 'select(.connection.hosts // [] | index("example.com")) | [.repository, .run_id, .connection.program] | @tsv'
```

## Export to a SIEM

Run `events` on a schedule, with `--since` a little longer than the interval, and send the lines on. An entry can appear again when its count went up. It then has the same `id`, so use `check_run_id`, `run_attempt` and `id` together as the key, and keep the latest one.

[export.sh](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/export.sh) does this for a SIEM that takes JSON lines.

Or let the SIEM read the files in `/data/events`. There is one file for each job.

This lists the programs that a run started from a temporary folder, and what started them:

```console
$ docker exec ci-guard /ci-guard events --data /data --run 9001 \
    | jq -r 'select(.program.program // "" | startswith("/tmp/")) | [.step_names[0], .program.started_by, .program.program] | @tsv'
```

## Act on new destinations and programs

Once five runs of a workflow have finished, a destination that none of them used raises `new-destination`, in the job summary and in the server's log. A run that can teach the server adds it to the known ones, so the alert appears once. [Known destinations](../concepts/how-it-works.md#known-destinations) says which runs count.

`new-program` does the same for [programs](../concepts/how-it-works.md#known-programs). It is noisier, because an ordinary change to a build can start new ones. Look at it for a while before you list it under `kill_on`.

## Stop a job on an alert

In enforce mode, `kill_on` ends a job when an alert is raised:

```yaml
kill_on: [runner-memory-access]
```

ci-guard then closes the network, ends every process that the job started, and fails the job. What isn't blocked has already begun when the alert is raised, so the program may finish it. A repository's own policy can add alerts, but not remove any.
