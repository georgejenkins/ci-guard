---
title: ci-guard command
parent: Reference
nav_order: 5
---

# ci-guard command

`ci-guard` checks policies and reads what the policy server keeps. To install it, you need [Go](https://go.dev/dl/) 1.27 or later:

```console
$ git clone https://github.com/georgejenkins/ci-guard
$ cd ci-guard
$ go install ./cmd/ci-guard
```

The policy server's image has it too, at `/ci-guard`.

All commands exit with 0 if they worked, with 1 if a policy is invalid or the server has no matching job, and with 2 if the arguments are wrong or a file can't be read.

## validate

```text
ci-guard validate [--central | --maximum] [FILE ...]
```

Checks policy files, and prints each problem with its line and column. Without a file it checks `.github/ci-policy.yml`, and warns if an entry under [`jobs`](policy-file.md#jobs) names a job that `.github/workflows` doesn't have. Warnings don't change the exit code.

| Option | The files are |
| --- | --- |
| | Local policies |
| `--central` | Central policies, or the `settings.yml` beside them |
| `--maximum` | Maximum policies for standalone mode |

```console
$ ci-guard validate .github/ci-policy.yml
.github/ci-policy.yml:2:7: error: mode must be one of: monitor, enforce
.github/ci-policy.yml:3:7: error: https://example.com: write a hostname without a scheme, such as example.com
.github/ci-policy.yml:3:28: warning: *.amazonaws.com: anyone can create names under amazonaws.com, so a build could send data to an attacker
```

It checks each file by itself. `explain` and the server also check that no job could match two central policies.

## explain

```text
ci-guard explain --repository OWNER/REPO [--job WORKFLOW/ID] [--local FILE] [--maximum FILE]
ci-guard explain --policies DIR --repository OWNER/REPO --repository-id ID --workflow-ref REF [--job ID] [--event NAME] [--local FILE]
```

Prints the policy that a job would get, and where each part comes from. With neither `--policies` nor `--maximum`, that is what [the repository's own policy](../guides/repository-policy.md) says.

| Option | Value |
| --- | --- |
| `--job` | The job, such as `build.yml/test`. With `--workflow-ref`, its ID is enough. Without this option, `explain` shows what a job gets that has no entry of its own. |
| `--maximum` | The maximum policy, for standalone mode |
| `--policies` | The folder with the central policies |
| `--repository`, `--repository-id` | The job's repository, and its numeric ID |
| `--workflow-ref` | Such as `example-org/api/.github/workflows/build.yml@refs/heads/main` |
| `--job-workflow-ref` | The reusable workflow, if the job is in one |
| `--event` | What started the workflow. The default is `push`. |
| `--local` | The repository's own policy. The default is `.github/ci-policy.yml`. |

## suggest

```text
ci-guard suggest --data DIR --repository-id ID --workflow-ref REF [--job LIST] [--event LIST] [--since TIME] [--programs]
ci-guard suggest [--programs] REPORT ...
```

Prints a policy that allows what earlier jobs did. It reads the policy server's data, or [reports](job-summary.md#the-report-as-json) that jobs saved.

| Option | Value |
| --- | --- |
| `--data` | The policy server's data folder |
| `--repository-id`, `--workflow-ref` | Which workflow, as under `match`. The ref can end in `*`. |
| `--job` | Only jobs with these IDs, such as `build,test` |
| `--event` | Only jobs that these events started, such as `push,schedule` |
| `--since` | Only what the server got since then: a duration such as `72h`, or a date such as `2026-12-31` |
| `--programs` | Also list the [programs](policy-file.md#programs) that steps started |

With [`tls_visibility`](policy-file.md#tls_visibility) in the policy, `suggest` also knows the requests. It writes a host under `https` only if all requests to it could be read. This is a part of what `ci-guard suggest report.json` prints:

```yaml
version: 1
mode: monitor
dns:
  - upload.example.com # curl, tool; in Deploy; not under https, because some requests can't be read
https:
  - host: registry.npmjs.org # node; in Install
    methods: [GET]
    paths:
      - "/is-odd"
      - "/left-pad/-/left-pad-1.3.0.tgz"
```

## events

```text
ci-guard events --data DIR [--repository OWNER/REPO] [--workflow-ref REF] [--run ID] [--since TIME] [--alerts]
```

Prints what the policy server keeps, as one JSON object per line. `--alerts` prints only alerts.

```json
{"time":"2026-12-31T02:27:31Z","repository":"example-org/api","workflow_ref":"example-org/api/.github/workflows/build.yml@refs/heads/main","job_id":"test","event_name":"push","run_id":"9001","run_attempt":"1","check_run_id":"1798683840","step_names":["Test"],"id":"b1a4f3293b6b17c4","alert":{"steps":[5],"source":"step","method":"process","program":"/usr/bin/head","args":"-c 1 /proc/3547/mem","name":"runner-memory-access","high":true,"detail":"process 3547","blocked":true,"count":1,"first":"2026-12-31T02:27:19Z"}}
```

Besides the job, a line has one of these:

| Field | Content |
| --- | --- |
| `connection`, `lookup`, `request`, `program`, `alert`, `step` | An entry of [the report](job-summary.md#the-report-as-json) |
| `gap` | What the job's events may be missing, as a sentence. [Troubleshooting](../troubleshooting.md#the-report-is-incomplete) explains the common ones. |
| `server_alert` | An [alert that the server raised](alerts.md#from-the-policy-server), with `detail` |

## firewall

```text
ci-guard firewall --policies DIR --repository OWNER/REPO --repository-id ID --workflow-ref REF [--server URL]
```

Prints the rules for [GitHub's own firewall](../guides/github-firewall.md). It takes the options of `explain`, and `--server` with the policy server's address. It lists names with wildcards on standard error, because GitHub's firewall can't have them.
