# ci-guard

**See what each step of a GitHub Actions job connects to and does, and block everything that its policy doesn't allow.**

[Documentation](https://georgejenkins.github.io/ci-guard/) · [Get started](docs/get-started.md) · [Recipes](docs/recipes/index.md) · [Examples](docs/examples/index.md) · [Security model](docs/concepts/security-model.md) · [Latest release](https://github.com/georgejenkins/ci-guard/releases/latest)

A build runs actions, packages and tools that nobody on your team wrote, beside your secrets. Attackers have used that to steal credentials, through [tj-actions, Trivy, npm packages and others](docs/why.md#real-attacks). ci-guard shows where such code connects, and in enforce mode keeps it from sending your secrets to hosts that you didn't allow.

- **One line to start.** Add a step to a workflow, and the job summary lists the connections, DNS lookups, programs and alerts of each step.
- **Rules for each job.** A file in your repository says which hosts, requests and programs a job can use. A step or a pull request can't change the rules of its own run.
- **Blocked before it happens.** The kernel and a proxy on the job's VM refuse what the policy rules out.
- **For one repository or many.** It works without a server. An optional policy server sets rules that repositories can only tighten, and keeps a history of what jobs did.

## What you see

Say a package that `npm ci` installs tries to steal the job's secrets. In enforce mode, the job summary then has rows like these:

> **Alerts**
>
> | Alert | Step | Program | Detail |
> | --- | --- | --- | --- |
> | **Accessed the memory of the GitHub runner, which holds the job's secrets** (blocked) | Run npm ci | `npm › sh › python3` | `process 2154` |
> | Opened a credential file | Run npm ci | `npm › sh › python3` | `/home/runner/.aws/credentials` |
>
> **Blocked**
>
> | Step | Program | Destination | Reason |
> | --- | --- | --- | --- |
> | Run npm ci | `curl` | `example.com` | The policy doesn't list this name. |
> | Run npm ci | `curl` | `192.0.2.1:8080` | Only DNS and ports 80 and 443 are open. |
> | Run npm ci | `curl` | `api.github.com` `POST /gists` | The policy doesn't allow this method and path. |

[Job summary](docs/reference/job-summary.md) explains every part, and [Alerts](docs/reference/alerts.md) what each alert means. Both are also available as JSON while the job runs.

## What it does

| | Monitor mode | Enforce mode |
| --- | --- | --- |
| Connections, DNS lookups, programs and risky actions | Listed for each step | Listed for each step |
| Hosts that the policy doesn't list | Listed | Blocked |
| Methods and paths of encrypted requests | Listed, if the policy [asks for it](docs/reference/policy-file.md#tls_visibility) | Checked for the hosts that the policy limits |
| Reading the runner's secrets, changing downloaded actions, programs that hide | An alert | Blocked, with an alert |
| Programs and parts of the kernel that the policy rules out | An alert | Blocked, with an alert |
| `sudo` | Unchanged | Doesn't work, unless the policy allows it |
| Docker | Unchanged | Image builds work, and containers only if the policy allows them |

[Why ci-guard](docs/why.md#attacks-it-protects-against) goes through the attacks that this protects against.

## Quick start

### 1. Monitor a job

Make ci-guard the first step, so that its setup runs before that of any other action:

```yaml
jobs:
  test:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: georgejenkins/ci-guard@<commit SHA>
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - run: npm ci
```

Replace `<commit SHA>` with the commit ID that the [latest release](https://github.com/georgejenkins/ci-guard/releases/latest) shows. Other commits don't work, because only a release's own commit has the built programs.

Run the workflow, and open **ci-guard: network activity** in its summary. Nothing is blocked yet. [Monitor your first job](docs/get-started.md) has the details.

### 2. See what it sends

Most connections are encrypted, so the summary has only their hosts. To see each request too, add `.github/ci-policy.yml` to the repository's default branch:

```yaml
version: 1
mode: monitor
tls_visibility: all
```

The summary then also has the method, host and path of each request, with those that can send data first:

| Step | Program | Host | Request |
| --- | --- | --- | --- |
| Use some tools | `curl` | `example.com` | `POST` `/collect` |
| Use some tools | `node` | `registry.npmjs.org` | `GET` `/is-odd` |

Headers, bodies and query strings are never recorded. A program with its own list of certificates can fail the first time, so read [what `tls_visibility` does](docs/reference/policy-file.md#tls_visibility) before you use it in a release.

### 3. Block what isn't allowed

Replace the file's content with what your jobs need, and switch to enforce mode:

```yaml
version: 1
mode: enforce
https: # for every job that isn't listed below
  - { host: registry.npmjs.org, methods: [GET, HEAD] } # install packages, but don't publish any
privileges: { sudo: false, docker: none }

jobs:
  ci.yml/test: # the workflow's file, and the job's ID in it
    privileges: { docker: restricted }
  release.yml/publish:
    https:
      - { host: uploads.github.com, methods: [POST], paths: ["/repos/example-org/api/releases/*"] }
```

You don't have to write it from nothing. [`ci-guard suggest`](docs/guides/enforce.md#2-suggest-a-policy) makes a policy from what earlier runs did, and the [recipes](docs/recipes/index.md) have one for npm, pip, Maven, Docker, Terraform, AWS and many other tools.

[Move a workflow to enforce mode](docs/guides/enforce.md) has all the steps, and [Write a repository's policy](docs/guides/repository-policy.md) explains the file.

## How it works

![Steps reach allowed hosts only through the gateway. The agent and Tetragon watch the steps, give the gateway its rules, and talk to the policy server.](docs/assets/how-it-works.svg)

| Part | What it does |
| --- | --- |
| Action | Starts the agent before the first step, and writes the job summary after the last one |
| Agent | Gets the job's policy, and finds the step behind each event |
| [Tetragon](https://tetragon.io/) | Watches programs, files and connections in the kernel, and makes it refuse what the policy rules out |
| Gateway | A DNS server and a proxy. The firewall sends the job's traffic to it, so programs need no proxy settings. |
| Policy server | Optional, and outside the VM. Gives each job its policy, and keeps events and alerts. |

[How it works](docs/concepts/how-it-works.md) follows a job from start to end, and [Architecture](docs/architecture/index.md) describes how each part intercepts what a job does.

## Choose a setup

| Setup | Who decides what a job can reach | What you need |
| --- | --- | --- |
| **A policy in the repository** | Whoever can push to its default branch | [The step](docs/get-started.md) and [a file](docs/guides/repository-policy.md) |
| **Standalone** | Each repository, up to a maximum that you set | [Your own copy of the action](docs/guides/standalone.md) |
| **With a policy server** | The platform team. A repository can only tighten its own rules. | [Your own copy of the action](docs/guides/your-copy.md), [a server and a GitHub App](docs/guides/policy-server.md) |

The policy server also raises an alert when a workflow goes somewhere new or starts a new program, and notices jobs that run without ci-guard.

With a policy server, each workflow gets a small guard job, which shows GitHub's identity token to the server and gets a ticket for each other job. Your build jobs don't need `id-token: write`, so a malicious package can't get a token for your cloud accounts there:

```yaml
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
      - run: npm ci
```

[Add a guard job to each workflow](docs/guides/policy-server.md#5-add-a-guard-job-to-each-workflow) explains it.

## Requirements

- A GitHub-hosted Ubuntu 24.04 or 26.04 runner with an x64 processor. On others, the job gets a warning and isn't monitored.
- For enforce mode, steps that don't need `sudo`. The rules run inside the job's VM, where root could switch them off. A policy can allow `sudo`, but then protects less. The [security model](docs/concepts/security-model.md) has the details.

## Documentation

| You want to | Read |
| --- | --- |
| Copy a workflow and a policy for your tools | [Recipes](docs/recipes/index.md), or the files in [examples](examples) |
| See each feature with a policy, a step and its result | [Examples](docs/examples/index.md) |
| Look up a field, an alert or a command | [Policy file](docs/reference/policy-file.md), [Alerts](docs/reference/alerts.md), [Commands](docs/reference/cli.md) |
| Know what changes for a job in enforce mode | [Enforce mode](docs/reference/enforce-mode.md) |
| Build images or run containers | [Containers](docs/guides/containers.md) |
| Set rules for many repositories | [Policy server](docs/guides/policy-server.md) |
| Fix an error | [Troubleshooting](docs/troubleshooting.md) |
| Review its security | [Security model](docs/concepts/security-model.md), [When something fails](docs/concepts/failures.md) |

## Security

[SECURITY.md](SECURITY.md) says how to report a vulnerability, and how to check that a release was built from this source.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) says how to test, build and release ci-guard.
