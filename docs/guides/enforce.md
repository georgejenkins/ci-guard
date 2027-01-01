---
title: Move a workflow to enforce mode
parent: Guides
nav_order: 4
---

# Move a workflow to enforce mode

Monitor first, turn what you saw into a policy, prepare the workflow, and then switch. The steps are the same with [a policy in the repository](repository-policy.md) and with a [policy server](policy-server.md).

If there is a [recipe](../recipes/index.md) for the tools that you use, start from its policy.

## 1. Collect runs

Give the workflow a policy with `mode: monitor`, and let it run a few times. Include unusual runs, such as releases and scheduled jobs, because they often need other hosts.

To see what jobs send to each host, and not only its name, add `tls_visibility: all`:

```yaml
version: 1
mode: monitor
tls_visibility: all
```

The summary then has the method and path of each request, and `suggest` writes rules for them. A program with its own list of certificates can fail the first time, so [read what it does](../reference/policy-file.md#tls_visibility) before you use it in a release.

## 2. Suggest a policy

Without a policy server, save a report in the last step of each job, and [upload it](../examples/alerts.md#fail-a-job-on-any-alert):

```yaml
- run: curl -s --unix-socket /run/ci-guard/agent.sock http://agent/report > report.json
```

Then give the reports of one job to `suggest`:

```console
$ ci-guard suggest report-1.json report-2.json
```

A policy server has kept what the jobs did. Add `--job` for the rules of single jobs:

```console
$ docker exec ci-guard /ci-guard suggest --data /data --repository-id 456789 \
    --workflow-ref example-org/api/.github/workflows/build.yml@refs/heads/main
```

It prints a policy that allows what those runs used, with the programs and steps in comments:

```yaml
version: 1
mode: monitor
dns:
  - registry.npmjs.org # node; in Install
  - example.com # curl; in Build
```

With `tls_visibility`, hosts whose requests could all be read are under `https`, with the methods and paths that were used:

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

Loosen the paths that change from run to run, such as those with a version. Here it is enough to allow only reading, because publishing a package needs `PUT`:

```yaml
https:
  - { host: registry.npmjs.org, methods: [GET, HEAD] }
```

[A connection stayed encrypted](../troubleshooting.md#a-connection-stayed-encrypted) explains why some requests can't be read.

It also lists what enforce mode would block even then, such as other ports and addresses without a name.

{: .warning }
> Check every line. If a step was malicious in one of those runs, its hosts are in the suggestion too.

## 3. Limit hosts that others can write to

Anyone can upload to a host such as a public object store, so allowing its name is enough to send secrets there. List such a host under `https` with the requests that the job needs:

```yaml
version: 1
mode: monitor
dns: [registry.npmjs.org]
https:
  - host: storage.googleapis.com
    methods: [GET, HEAD]
    paths: ["/example-org-artifacts/*"]
```

ci-guard then decrypts the traffic to that host to check each request. Avoid wildcards for domains where anyone can create a name, such as `*.amazonaws.com`. `ci-guard validate` warns about them.

### Limit the programs too

This is optional, and suits workflows that do the same thing each time, such as a deployment. Add `--programs` to `suggest`, and the policy also gets a list of the programs that steps started:

```yaml
programs:
  allow:
    - "/opt/hostedtoolcache/node/*" # in Install
    - "/usr/bin/bash" # in Install, Build
    - "/usr/bin/git" # only in 1 of 5 runs; in Check out
privileges: { user_namespaces: false }
```

Put it in the policy while it is still in monitor mode. Each program that is missing then raises [`program-not-allowed`](../reference/alerts.md#programs-outside-the-policy), and still runs. New versions of the runner's image can bring other paths, so prefer folders such as `/usr/lib/git-core/*` to single files in them. [What a list can't do](../reference/policy-file.md#programs) is part of the reference.

## 4. Prepare the workflow

| If a step | Then |
| --- | --- |
| uses `sudo` to install packages | Install them without root, or use a job container that has them |
| uses `sudo` for networks or mounts of its own, such as in tests | Run it with `podman unshare`. It is then root in a [user namespace](../reference/policy-file.md#parts-of-the-kernel), and has no power over the VM. If it connects to other ports there, leave [`proxy-only-egress`](../reference/policy-file.md#tetragon) out for that job. |
| uses `docker/setup-buildx-action` or `docker/setup-qemu-action` | Remove those actions. `docker build` uses [BuildKit without root](containers.md). |
| runs containers, `docker compose` or `services:` | Allow [`docker: restricted`](containers.md) for that job |
| needs more than the others, or holds a token that the others don't need | Move it to a job of its own, with [its own rules](repository-policy.md#give-jobs-their-own-rules) |
| connects to a port other than 80 or 443 | Change it. Only DNS, HTTP and HTTPS leave the VM. |
| writes to `/usr` or `/opt` | Write to the home folder. `npm install -g` does so by itself. |
| raised [`hidden-program`](../reference/alerts.md#hidden-programs) | Find out what it ran. If the job needs it, list the other policies under [`tetragon`](../reference/policy-file.md#tetragon) without `hidden-programs`. |

[Enforce mode](../reference/enforce-mode.md) has the full list.

If the policy limits [programs or parts of the kernel](../reference/policy-file.md#programs), use ci-guard `v0.2.0` or later. The policy server refuses older ones, because they would ignore these limits.

## 5. Switch

Check the last runs' summaries. The tables **Names outside the policy**, **Connections that enforce mode would block** and **Requests that enforce mode would block** should be missing, or list only what you want to block. The last one needs [`tls_visibility`](../reference/policy-file.md#tls_visibility), at least with `true`, and is the only one that checks methods and paths. The same goes for alerts with "(enforce mode would block it)". Then set the mode in the policy:

```yaml
mode: enforce
```

The next run uses it. A job that is running keeps the policy that it started with.

If something is blocked that the job needs, the job summary names the program, the host and the reason. Add the host to the policy and run the job again.

With `jobs`, or `match` on a policy server, you can switch one job after the other.

## 6. Add a policy for pull requests

This is only for a policy server. A repository's own policy covers all runs, whatever started them.

Runs for pull requests have another `workflow_ref`, which ends in `refs/pull/<number>/merge`, so the policy for `main` doesn't match them. They can also change the workflow file. Give them a policy of their own that allows less:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/pull/*
  event_name: [pull_request]
mode: enforce
dns: [registry.npmjs.org]
privileges: { sudo: false, docker: none }
```

Pull requests from forks can't identify themselves. They always get the strict default.

## 7. Enforce the strict default

On a policy server and in standalone mode, jobs that no policy matches stay in monitor mode until the date in `enforce_unlisted_from`. Set it in `settings.yml` when most workflows have a policy.
