---
title: Set up the policy server
parent: Guides
nav_order: 3
---

# Set up the policy server

The server gives each job its policy, keeps what each job did, and notices jobs that go on without ci-guard. You need an organization on github.com, a place to run a container, and an address that GitHub-hosted runners can reach over the internet.

## 1. Create a GitHub App

Create an App in your organization:

- **Repository permissions:** Contents (read) and Actions (read). The server reads policies and workflow files, and asks whether a job is running.
- **Webhook:** off, unless you want [alerts for jobs that never check in](#notice-jobs-that-skip-ci-guard).

Install it on every repository that will use ci-guard, and on the one that will hold the policies. Create a private key and download it.

## 2. Create a repository for the policies

Use a private repository that only your platform team can push to. Put one `.yml` file for each workflow in a folder, such as `policies/`:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: monitor
dns: [registry.npmjs.org]
```

`gh api repos/example-org/api --jq .id` prints a repository's ID. Start in monitor mode, because [enforce mode needs some preparation](enforce.md).

Put a `settings.yml` beside the policies. It applies to every job:

```yaml
version: 1
blocklist: ["*.ngrok.io", webhook.site]
enforce_unlisted_from: 2027-06-01
credentials:
  - file: ~/.config/acme/token
    programs: [acme]
```

It can also have the [credential files of your own tools](../reference/policy-file.md#credentials), [variables that a step shouldn't set for later ones](../reference/policy-file.md#risky_settings) and [alerts that are normal for your builds](../reference/policy-file.md#expected_alerts).

Check the files with [the `ci-guard` command](../reference/cli.md) before you push them:

```console
$ ci-guard validate --central policies/*.yml
policies/build.yml: valid central policy
policies/settings.yml: valid settings
```

{: .warning }
> If one file is invalid, or one job could match two files, the server refuses the whole set and keeps the last good one. Run `validate` in that repository's own CI, as in [check-policies.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/check-policies.yml). The server also checks for overlaps and writes the reason to its log.

## 3. Run the server

Build the image and start it:

```console
$ docker build -t ci-guard-server .
$ docker run -d --name ci-guard -p 127.0.0.1:8080:8080 \
    -v ci-guard:/data -v "$PWD/app.pem:/app.pem:ro" ci-guard-server \
    --audience https://ci-guard.example.com \
    --owner-id 12345678 \
    --app-id 123456 --app-key-file /app.pem \
    --policy-repo example-org/ci-policies/policies \
    --identify-workflow example-org/ci-guard/.github/workflows/identify.yml
```

- `--audience` is the server's public address.
- `--owner-id` is the number that `gh api orgs/example-org --jq .id` prints. The server refuses jobs of any other owner.
- `--identify-workflow` is a file that the [next step](#4-connect-the-action) adds to your copy of the action.
- User 65532 must be able to read the key file.
- `/data` has to survive a restart, because it holds the policy that each job was given.

The server speaks plain HTTP. Put something in front of it that adds HTTPS and passes everything under `/v1/` on. Then check it:

```console
$ curl https://ci-guard.example.com/healthz
ok
```

[compose.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/compose.yml) does all this with Docker Compose, and has a proxy that gets a certificate by itself. The proxy's image is pinned to a digest, so it doesn't update by itself: take the new one from that file, or let Dependabot propose updates for `docker-compose` in the repository where you keep your copy. [Policy server](../reference/server.md) lists all options.

## 4. Connect the action

In [your own copy of the action](your-copy.md):

1. Set `server` in `config.json` to the same address as `--audience`:

   ```json
   {
     "server": "https://ci-guard.example.com",
     "standalone": false
   }
   ```

2. Add [identify.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/identify.yml) as `.github/workflows/identify.yml`, and set `SERVER` in it to the same address. The next section says what it is for.

{: .warning }
> From now on, every job that uses this copy needs an answer from the server. A job whose policy can't be read fails, because it might be one to enforce.

If you use `settings.yml`, put a copy of it beside `config.json`. It applies to jobs that the server can't know, such as those of pull requests from forks.

## 5. Add a guard job to each workflow

The server has to know which job asks for a policy. GitHub can prove that with an identity token, but it gives the permission for that, `id-token: write`, to a whole job. Every package that the job installs could then get a token for your cloud accounts too. So only one small job gets the permission. This guard job runs nothing but `identify.yml`, and gets a ticket from the server for each other job:

{% raw %}
```yaml
permissions:
  contents: read
jobs:
  guard:
    permissions:
      id-token: write
    uses: example-org/ci-guard/.github/workflows/identify.yml@<commit SHA>
  build:
    needs: guard
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```
{% endraw %}

- **Every job needs `guard`,** also one that comes after another job: `needs: [guard, build]`. GitHub passes tickets on only to jobs that list it there.
- **No other job needs `id-token: write` for ci-guard.** A job that [logs in or publishes](../recipes/index.md#jobs-that-log-in-or-publish) with its identity has the permission for that, and uses a ticket like the others.
- **A job without a ticket** gets the [strict default](../reference/policy-file.md#the-strict-default). Pull requests from forks never have one, because GitHub gives them no identity token.
- **A job with a matrix** has one ticket for all its copies, and needs no other lines.
- **The guard job is for one workflow file.** It can't be inside a reusable workflow that your repositories call.

[Identity tokens and tickets](../concepts/security-model.md#identity-tokens-and-tickets) says what a ticket proves, and what someone could do with a stolen one.

### Jobs that run after a failure

A job with `if: always()` also runs if the guard job failed, and then there are no tickets. Without a default, the expression fails the job:

{% raw %}
```yaml
ticket: ${{ fromJSON(needs.guard.outputs.tickets || '{}')[github.job] }}
```
{% endraw %}

### Jobs in reusable workflows

A job that calls a reusable workflow has a ticket too. Pass it on as an input, with the ID of the calling job:

{% raw %}
```yaml
  scan:
    needs: guard
    uses: example-org/workflows/.github/workflows/scan.yml@<commit SHA>
    with:
      ticket: ${{ fromJSON(needs.guard.outputs.tickets).scan }}
```
{% endraw %}

The reusable workflow declares the input, and gives it to ci-guard in each of its jobs:

{% raw %}
```yaml
on:
  workflow_call:
    inputs:
      ticket:
        type: string
        required: true
jobs:
  trivy:
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ inputs.ticket }}
```
{% endraw %}

A ticket doesn't prove that the job is in that reusable workflow. If a policy has [`job_workflow_ref`](../reference/policy-file.md#match), leave out the ticket and give the job `id-token: write` instead. ci-guard then uses the job's own token.

## 6. Check it

Run a workflow. Its job summary names the policy:

```text
Policy: build.yml at version 9a0ad5625889, monitor mode.
```

If it says "the strict default", it also says why: the job had no ticket, or no policy matched it. For the second, compare `match` with the job's `workflow_ref`, which the server's log has:

```console
$ docker logs ci-guard 2>&1 | grep "policy bound"
```

## Notice jobs that skip ci-guard

The server can raise an alert when a job of a repository with a policy runs without asking for it. GitHub has to tell the server about jobs:

1. Turn on the App's webhook, with the address `https://ci-guard.example.com/v1/github/events` and a secret of at least 16 characters.
2. Subscribe it to the event **Workflow job**. That needs the Actions (read) permission.
3. Start the server with `--webhook-secret-file` and a file that has the same secret.

It then expects every job of every repository that a policy names, including jobs in other workflows. Such a job raises `never-checked-in` after 5 minutes, or when it ends. Jobs of pull requests from forks don't, because they can't get a ticket. Neither do guard jobs that got their tickets.

## Cancel jobs that go on without ci-guard

With `--cancel-runs`, the server cancels the run of a job in enforce mode that raised `never-checked-in`, `agent-silent` or `monitoring-stopped`. The App then needs Actions (read and write). If the run goes on after 30 seconds, the server forces it to stop.

## Next

- [Move a workflow to enforce mode](enforce.md)
- [Send alerts and events to a SIEM](events.md)
