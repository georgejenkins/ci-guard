---
title: Move a workflow to enforce mode
parent: Guides
nav_order: 3
---

# Move a workflow to enforce mode

Monitor first, turn what you saw into a policy, prepare the workflow, and then switch. This guide uses a [policy server](policy-server.md). In [standalone mode](standalone.md) the steps are the same, but each repository has its own policy file.

If there is a [recipe](../recipes/index.md) for the tools that you use, start from its policy.

## 1. Collect runs

Give the workflow a policy with `mode: monitor`, and let it run a few times. Include unusual runs, such as releases and scheduled jobs, because they often need other hosts.

## 2. Suggest a policy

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

It also lists what enforce mode would block even then, such as other ports and addresses without a name.

{: .warning }
> Check every line. If a step was malicious in one of those runs, its hosts are in the suggestion too.

Without a server, save a report in the last step of the job, and give the file to `suggest`:

```yaml
- run: curl -s --unix-socket /run/ci-guard/agent.sock http://agent/report > report.json
```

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
| uses `docker/setup-buildx-action` or `docker/setup-qemu-action` | Remove those actions. `docker build` uses [BuildKit without root](containers.md). |
| runs containers, `docker compose` or `services:` | Ask for [`docker: restricted`](containers.md) in the central policy |
| connects to a port other than 80 or 443 | Change it. Only DNS, HTTP and HTTPS leave the VM. |
| writes to `/usr` or `/opt` | Write to the home folder. `npm install -g` does so by itself. |
| raised [`hidden-program`](../reference/alerts.md#hidden-programs) | Find out what it ran. If the job needs it, list the other policies under [`tetragon`](../reference/policy-file.md#tetragon) without `hidden-programs`. |

[Enforce mode](../reference/enforce-mode.md) has the full list.

If the policy limits [programs or parts of the kernel](../reference/policy-file.md#programs), use a release of ci-guard after `v0.1.0`. The policy server refuses older ones, because they would ignore these limits.

## 5. Switch

Check the last runs' summaries. The tables **Names outside the policy** and **Connections that enforce mode would block** should be empty, or list only what you want to block. The same goes for alerts with "(enforce mode would block it)". Then set the mode in the central policy:

```yaml
mode: enforce
```

The next run uses it. A job that is running keeps the policy that it started with.

If something is blocked that the job needs, the job summary names the program, the host and the reason. Add the host to the policy and run the job again.

## 6. Add a policy for pull requests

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

Jobs that no policy matches stay in monitor mode until the date in `enforce_unlisted_from`. Set it in `settings.yml` when most workflows have a policy.
