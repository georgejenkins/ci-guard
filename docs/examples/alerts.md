---
title: Use alerts and history
parent: Examples
nav_order: 5
---

# Use alerts and history

## Stop a job on an alert

In enforce mode, an alert under `kill_on` closes the network, ends every process of the job, and fails it:

```yaml
kill_on: [runner-memory-access, tampering, root-gained]
```

The job's log then says:

```text
ci-guard stopped this job at 17:47:31 UTC, because its policy says so for this alert: runner-memory-access: process 2099, by head.
```

Every name in [Alerts](../reference/alerts.md#from-a-job) can be used. Start with those marked **high**, because ordinary builds don't raise them.

## Fail a job on any alert

A step can read the report while the job runs. This needs no policy and works in monitor mode too. Put it last:

```yaml
- name: Check the report
  if: always()
  run: |
    curl -s --unix-socket /run/ci-guard/agent.sock http://agent/report > report.json
    jq -r '.alerts[] | "\(.name): \(.detail // "") by \(.program)"' report.json
    jq -e '.alerts == []' report.json > /dev/null
- uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
  if: always()
  with: { name: ci-guard-report, path: report.json }
```

It prints a line for each alert:

```text
credential-access: /home/runner/.npmrc by /usr/bin/cat
```

Alerts that [the policy expects](#expect-an-alert) aren't in this list. Without a policy, leave one out with `jq -e '[.alerts[] | select(.name != "source-changed")] == []'`. [The report as JSON](../reference/job-summary.md#the-report-as-json) has all fields.

## Expect an alert

Some builds have a good reason for an alert. Say so in the policy, or in `settings.yml` for every job:

```yaml
expected_alerts:
  - alert: process-environment-access
    program: /usr/bin/ps
    reason: The build shows its own processes.
```

```yaml
- name: Show the processes
  run: ps auxe > processes.txt
```

The alert is then in a list of its own, **Alerts that the policy expects**, and doesn't count for `kill_on`:

| Alert | Step | Program | Reason |
| --- | --- | --- | --- |
| Read another process's environment variables | Show the processes | `bash › ps` | The build shows its own processes. |

Anything that is blocked stays blocked.

## Notice what is new

With a policy server, this needs no setting. Once five runs of a workflow have finished, a host or a program that none of them used raises an alert:

| Alert | Step | Program | Detail |
| --- | --- | --- | --- |
| Used a destination that earlier runs didn't | Test | `bash › npm › node › curl` | `example.org` |
| Started a program that earlier runs didn't | Test | `bash › npm › node › sh › made` | `/tmp/tmp.*/made` |

This finds a dependency that starts to do something else after an update, even if the policy allows the host.

## Search what jobs did

The policy server keeps what each job did for 60 days. `ci-guard events` prints it as JSON lines, so `jq` can answer questions such as these.

Which workflows connected to a host in the last week?

```console
$ docker exec ci-guard /ci-guard events --data /data --since 168h \
    | jq -r 'select(.connection.hosts // [] | index("example.com")) | .workflow_ref' | sort -u
```

Which alerts did a repository raise, and in which step?

```console
$ docker exec ci-guard /ci-guard events --data /data --repository example-org/api --since 24h --alerts \
    | jq -r 'select(.alert) | [.run_id, .step_names[0], .alert.name, .alert.detail] | @tsv'
```

Which programs ran from a temporary folder?

```console
$ docker exec ci-guard /ci-guard events --data /data --since 24h \
    | jq -r 'select(.program.program // "" | startswith("/tmp/")) | [.workflow_ref, .program.program] | @tsv' | sort -u
```

## Send events to a SIEM

[export.sh](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/export.sh) sends the last 70 minutes to an address that takes JSON lines. Run it every hour:

```console
$ SIEM_URL=https://siem.example.com/ingest SIEM_TOKEN=... ./export.sh
```

To get alerts at once, send the server's log to your log system instead, and [make a rule for `"msg":"alert"`](../guides/events.md#follow-alerts).
