---
title: Troubleshooting
nav_order: 10
---

# Troubleshooting

Find the message in the job's log, in the job summary, or in the policy server's log.

## Something is blocked

The table **Blocked** in the job summary names the step, the program, the host and one of these reasons:

| Reason | What to do |
| --- | --- |
| The policy doesn't list this name, or host | Add the host to the policy, if the job needs it. If the repository has its own `.github/ci-policy.yml`, both have to allow it. |
| The policy doesn't allow this method and path | Add the method or path to the host's entry under `https`. `GET` doesn't include `HEAD`. |
| The central blocklist has this host | Ask the platform team. No policy can allow it. |
| Only DNS and ports 80 and 443 are open | Use HTTPS. For git, use `https://` addresses instead of `ssh://`. |
| The VM's own network is closed | The program tried to reach a private address. Use a public name. |
| It isn't HTTPS | Something other than TLS was sent to port 443. |
| It doesn't name a host | The program connected without a server name. Update it, or use the host's name instead of its address. |

Rows with **VM service** and `chronyd` come from the service that sets the VM's clock, and not from your job. They are harmless, and the policy needs no change. If a row with port 123 names a step instead, check it like any other.

These show under **Allowed, but failed**:

| Reason | What to do |
| --- | --- |
| The program didn't accept ci-guard's certificate | The program has its own certificate list. See [Certificates](reference/enforce-mode.md#certificates). In monitor mode with [`tls_visibility`](reference/policy-file.md#tls_visibility), this happens once per program, or once per host if it accepts the certificate for others. Its later connections work. |
| The program closed the connection without a request, probably because of ci-guard's certificate | The same. Some programs look at the certificate late. It can also be a program that only tests whether it can connect. |
| The host's address isn't allowed | The name leads to a private address. |

### A connection stayed encrypted

With [`tls_visibility`](reference/policy-file.md#tls_visibility), the summary lists connections whose requests couldn't be read under **Connections that stayed encrypted**. They worked as usual:

| Step | Program | Host | Reason |
| --- | --- | --- | --- |
| Test | `java` | `repo.example.com` | This Java program has its own list of certificates. |
| Deploy | `tool` | `upload.example.com` | The program doesn't accept ci-guard's certificate. |

Most of these can't reach a host under `https` in enforce mode, so look at the reason before you switch:

| Reason | What to do |
| --- | --- |
| This Java program has its own list of certificates | [Point it to the system's list](reference/enforce-mode.md#java). |
| The program doesn't accept ci-guard's certificate | If the program has an option or a variable for more certificates, point it to `/etc/ssl/certs/ca-certificates.crt`. See [Certificates](reference/enforce-mode.md#certificates). |
| It comes from a container | `tls_visibility` doesn't cover containers that a step starts or image builds. In enforce mode, containers get [the certificate and the variables for it](reference/enforce-mode.md#certificates), and `RUN` steps need `build_proxy: true`. |
| It comes from another service on the VM, such as Docker | Nothing. `docker pull` shows like this, and works in enforce mode too. |
| The VM doesn't trust the server's certificate | This is usual for a company's internal server. List the host under `dns`. |
| The server asks for the program's own certificate | List the host under `dns`. |
| The program uses an old version of TLS | Update the program. ci-guard reads TLS 1.2 and 1.3. |
| The program doesn't name a host | Update the program, or use the host's name instead of its address. Enforce mode blocks this. |
| The connection can't be read as TLS | The program sends something else to port 443. Enforce mode blocks this. |
| It isn't HTTP | The program uses another protocol inside TLS. List the host under `dns`. |
| ci-guard can't connect to the server in the same way | The server may have been down for a moment. If it stays like this, list the host under `dns`. |

### Requests to `api.github.com` are missing

On some hosted runners, GitHub has a proxy for `api.github.com` on the VM, and connections inside the VM aren't listed. The end of the summary then says:

```text
Connections to api.github.com are left out too, because a DNS server on the VM said that it is the VM itself. On some hosted runners, GitHub has a proxy for api.github.com there.
```

Set [`tls_visibility: true`](reference/policy-file.md#tls_visibility) in the policy to see these requests. In enforce mode they are always listed.

### Pushing to another repository fails

By default a job can write only to its own repository. To allow another one, list `github.com` under `https`. The entry replaces the built-in limits, so it has to include everything that the job reads or writes there:

```yaml
https:
  - host: github.com
    methods: [GET, HEAD, POST]
    paths:
      - /example-org/api/*
      - /example-org/api.git/*
      - /example-org/releases/*
      - /example-org/releases.git/*
```

For GitHub's API, do the same with `api.github.com` and paths such as `/repos/example-org/releases/*`.

## A command fails

| Message | What to do |
| --- | --- |
| `ci-guard: this job's policy doesn't allow sudo.` | Do it without root. If that isn't possible, use a [job container](guides/containers.md#run-containers) with what you need. |
| `… only allows image builds without root … remove docker/setup-buildx-action.` | Remove `docker/setup-buildx-action` and `docker/setup-qemu-action` from the workflow. |
| `… doesn't allow containers.` | The job's policy needs `privileges: { docker: restricted }`. |
| Another message from Docker that starts with `ci-guard:` | It names the option that [isn't allowed](reference/enforce-mode.md#containers). |
| A certificate error in a `RUN` step | See [Build an image](guides/containers.md#build-an-image). |
| `permission denied` or `read-only file system` in `/usr` or `/opt` | Write to the home folder. |
| `operation not permitted` when connecting | `proxy-only-egress` stopped a connection to a port other than 53, 80 or 443. |
| `operation not permitted` when starting a program | Look at the alerts in the job summary. `hidden-program`: it [has no file or a very long path](reference/alerts.md#hidden-programs). `program-not-allowed`: add it to [`programs`](reference/policy-file.md#programs) in the policy, by the path in the alert. |
| `operation not permitted` when writing to `~/work/_actions` or the runner's folder | `protect-actions` keeps steps from changing what later steps run. Copy the file and change the copy. If an action changes its own files, [leave `protect-actions` out](reference/policy-file.md#tetragon). |
| `operation not permitted` from a browser, `unshare` or `bwrap` | The policy has `user_namespaces: false`. Start Chrome with `--no-sandbox`, or ask for the setting to be removed. |

## The setup fails

| Message | What to do |
| --- | --- |
| `This job is not monitored: …` | The message gives the reason, such as an unsupported runner. The job goes on. |
| `only Linux runners are supported`, `arm64 runners aren't supported` | ci-guard can't enforce the job's policy there. Leave it out of this job. |
| `the policy server can't be reached` | Check the server and its address in `config.json`. GitHub-hosted runners must be able to reach it. The agent tried for 60 seconds. |
| `the policy server refused: …` | See [below](#the-policy-server-refuses-a-job). |
| `whether this repository has a policy of its own can't be read` | Add `contents: read` under `permissions`. If the message says that a limit is used up, the repository's jobs [made too many API requests](concepts/failures.md#outside-the-job) in the last hour. |
| `.github/ci-policy.yml at commit … ` and a list of problems | Run `ci-guard validate` in the repository and correct the file on its default branch. |
| `this job started the container …, which its policy doesn't allow` | A service container or the job's own container needs `docker: restricted`, or uses an option that isn't allowed. |
| `the policy limits a host with a wildcard by method or path` | List each host under `https` by its full name. |
| `the job's user is in the group …, whose members can become root` | The runner's image differs from GitHub's. Remove the user from the group. |
| `config.json has both a server and standalone: true` | Choose one. |
| `standalone mode needs maximum-policy.yml beside config.json` | Add [the file](guides/standalone.md) to your copy of the action. |

## The policy isn't the one you expected

The first lines of the summary name the policy and the reason.

| Message | What to do |
| --- | --- |
| `No central policy matches this job.` | Compare [`match`](reference/policy-file.md#match) with the job. A pull request has another ref than its branch. In the server's log, `policy bound` has the job's `workflow_ref` and event. |
| `This job has no ticket from its workflow's guard job.` | Add [the guard job](guides/policy-server.md#5-add-a-guard-job-to-each-workflow), list it under `needs`, and pass the job's ticket to ci-guard. If the guard job says that GitHub gives no identity token, give it `id-token: write`. Pull requests from forks can't have a ticket. |
| `Nothing is blocked`, although the repository has a policy | The file has to be on the default branch. If it is, use the latest release of ci-guard in the workflow. |
| Another [entry](reference/policy-file.md#jobs) than you expected, or none | The first lines of the summary name it. `ci-guard validate` warns about entries for jobs that don't exist. |
| `Requested in this repository's own policy, but not applied` | The central policy doesn't allow these. Ask the platform team to add them. |

`ci-guard explain` prints the policy that a job would get.

## The policy server refuses a job

The guard job, or the job itself, shows the reason. The server's log has it too, with `"msg":"request refused"`:

| Reason | What to do |
| --- | --- |
| `this server doesn't serve the repository's owner` | Add the owner's numeric ID with `--owner-id`. |
| `the identity token isn't valid` | Usually `server` in `config.json` differs from `--audience`. They must be the same, also in a trailing slash. |
| `the GitHub App has no access to the repository` | Install the App on the repository. |
| `there are rules for single jobs of this workflow, but this release of the action doesn't say which job it is in` | Use the latest release of ci-guard in the workflow. |
| `the job isn't running` | A finished job, or a copy of its token, asked for a policy. |
| `GitHub hasn't confirmed that the job is running` | GitHub's API is slow or down, or the App lacks the Actions (read) permission. |
| `only a job of … gets tickets` | The guard job has to call the workflow that `--identify-workflow` names. Don't copy its steps into a job of your own. |
| `this server gives no tickets` | Start the server with [`--identify-workflow`](reference/server.md#options). |
| `this is the job …, but its ticket is for the job …` | Use `[github.job]` in the expression for `ticket`, and not the name of another job. |
| `something else has used a ticket for this job`, `another job has used the ticket of the job …` | The server has also raised [`ticket-reused`](reference/alerts.md#from-the-policy-server). Two jobs with the same ticket are a mistake in the workflow. Otherwise, find out which step or person used it before you run the job again. |
| `the ticket isn't valid` | The server doesn't have the ticket. It keeps them in `--data` for 60 days, so this folder has to survive a restart. |
| `send the job's identity token as a bearer token` | The server is older than the action, and doesn't know tickets. Update the server. |
| `this release of the action doesn't know the policy's rules…` | Use the latest release of ci-guard in the workflow. |
| `loading central policies` | The server has no valid set yet. The message names the file and the line. |

## The report is incomplete

The summary lists the reasons under **This report is incomplete**. Common ones:

| Message | Meaning |
| --- | --- |
| `N events of this job never reached the policy server.` | The server was down at the end of the job. The job summary still has them. |
| `The job raised more alerts than the agent keeps, …` | The details of some alerts are missing. All of them still count for `kill_on` and the policy server's log. |
| `Not kept: N more … alerts.` | How many alerts of one kind are missing. See [Very many alerts](reference/alerts.md#very-many-alerts) for an example. |
| `Tetragon lost N events.` | The job did more at once than could be recorded. Some rows may be missing. |
| `Encrypted requests are not read, although the policy says so. …` | ci-guard couldn't prepare the job for [`tls_visibility`](reference/policy-file.md#tls_visibility), so the report has only hosts. The job itself isn't affected. |
| `Monitoring stopped working before the end of the job.` | Look for a `tampering` alert. If there is none, the runner may have been out of memory. |
