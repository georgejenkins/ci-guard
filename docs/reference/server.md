---
title: Policy server
parent: Reference
nav_order: 6
---

# Policy server

`ci-guard-server` gives each job its policy and keeps what the job did. [Set up the policy server](../guides/policy-server.md) has the steps.

## Options

| Option | Value |
| --- | --- |
| `--audience URL` | Required. The server's public address, which jobs' identity tokens have to be made for. |
| `--owner-id ID` | Required. The numeric ID of an organization or user whose repositories are served. It can be repeated. |
| `--data DIR` | Required. Where the server keeps its data. The image sets it to `/data`. |
| `--policy-repo OWNER/REPO[/FOLDER]` | Read the policies from this repository's default branch, through the GitHub App |
| `--policy-dir DIR` | Read them from a folder instead |
| `--app-id ID` | The GitHub App's ID or client ID |
| `--app-key-file FILE` | The App's private key |
| `--no-app` | Work without an App. See [below](#without-a-github-app). |
| `--identify-workflow OWNER/REPO/.github/workflows/FILE` | The workflow that [guard jobs](../guides/policy-server.md#5-add-a-guard-job-to-each-workflow) call, in any version. Only its jobs get tickets. Without this option, the server gives none. |
| `--webhook-secret-file FILE` | The App's webhook secret, of at least 16 characters. Needed for `never-checked-in`. |
| `--cancel-runs` | Cancel the run of a job in enforce mode that goes on without its agent. The App needs Actions (read and write). |
| `--listen ADDRESS` | Default `:8080` |
| `--refresh DURATION` | How often to look for new policies. Default `1m`, at least `10s`. |
| `--issuer URL` | Who signs the tokens. Default GitHub. |
| `--github-api URL` | Default `https://api.github.com` |

It exits with 2 if the options are wrong, and with 1 if it can't start or go on.

### Without a GitHub App

With `--no-app` and `--policy-dir`, the server accepts any valid identity token and doesn't confirm that the job is running. It also can't give tickets, read a repository's own policy, raise `agent-silent`, or cancel runs. Use it for tests.

## Addresses

The server speaks plain HTTP and expects something in front of it that adds HTTPS.

| Address | Who uses it |
| --- | --- |
| `GET /healthz` | Your monitoring. It answers `ok`. |
| `POST /v1/tickets` | A guard job asks for tickets, with its identity token. The answer is a JSON object with a ticket for each job ID. |
| `POST /v1/bind` | A job's agent asks for its policy, with the job's ticket or its own identity token. |
| `POST /v1/health` | The agent reports every 10 seconds that it still works. |
| `POST /v1/events` | The agent sends what the job did, every 10 seconds and at the end. |
| `POST /v1/github/events` | GitHub's webhook, if `--webhook-secret-file` is set |

Reports are signed with a key that only the job's agent has. Requests to `/v1/events` can be up to 1 MiB, and those of GitHub's webhook up to 5 MiB.

## How it chooses a policy

1. It finds the guard job that got the ticket, which says what the run is. The ticket says which job it is for. If the job sends an identity token of its own, the server checks that instead.
2. It asks GitHub whether the job is in that run, and running.
3. It finds the central policy that matches, or takes the strict default.
4. It reads `.github/ci-policy.yml` from the repository's default branch, or from the base branch of a pull request, and merges it.
5. It ties the result to the job, the attempt and the agent's key.

A later request for the same job gets the same policy, whatever it contains and whatever has changed since. With a ticket, only the agent's key gets an answer. Any other is refused.

For an identity token, from a guard job or any other, the server checks the signature, issuer, audience and expiry, and that `--owner-id` lists the repository's owner. To give tickets, it also reads the workflow file at the commit that the run uses. A guard job that asks again gets the same tickets.

## Data

| Path in `--data` | Content | Kept for |
| --- | --- | --- |
| `bindings/` | The policy that each job was given | 60 days |
| `tickets/` | The tickets that each guard job got, and which jobs have used them | 60 days |
| `events/` | What each job did, one file per job | 60 days, up to about 8 MB per job. If a job does more than that, alerts come first. |
| `baselines/` | The destinations and programs that each workflow uses | 60 days after its last run |
| `policies.json` | The last good central policies, for when their repository can't be read | Until the next good set |

Use a disk that survives a restart. Run one copy of the server, or give all copies the same disk.

## Log

The server writes JSON lines to standard error. These messages matter most:

| `msg` | Meaning |
| --- | --- |
| `alert` | An [alert](alerts.md). `from` says whether the agent or the server raised it. For one from the agent, `count` is how many of this name the job has raised so far. If there are more later, the alert comes again with the new number. |
| `tickets given` | A guard job got its tickets. `jobs` is how many. |
| `policy bound` | A job was given its policy. `ticket` says whether it asked with one. |
| `a second key asked for a job's policy; the first one keeps it` | Something else in a job with an identity token of its own asked for the policy too. |
| `the agent stopped the job` | An alert under `kill_on` was raised. |
| `request refused` | `reason` says why. See [Troubleshooting](../troubleshooting.md#the-policy-server-refuses-a-job). |
