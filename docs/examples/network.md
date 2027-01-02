---
title: Limit the network
parent: Examples
nav_order: 1
---

# Limit the network

## Allow only known hosts

A job can connect only to the hosts under `dns`, and to those that [GitHub's runner needs](../reference/policy-file.md#hosts-that-every-job-can-reach).

```yaml
version: 1
mode: enforce
dns: [registry.npmjs.org, "*.example.net"]
```

```yaml
- name: Send data elsewhere
  run: curl -s -d "$DATA" https://example.com
```

The name doesn't exist for this step, so `curl` never connects:

| Step | Program | Destination | Reason |
| --- | --- | --- | --- |
| Send data elsewhere | `curl` | `example.com` | The policy doesn't list this name. |

An address without a name, and any port other than 53, 80 and 443, is refused too:

```yaml
- name: Connect to an address
  run: curl -s --max-time 5 http://192.0.2.1:8080
```

| Step | Program | Destination | Reason |
| --- | --- | --- | --- |
| Connect to an address | `curl` | `192.0.2.1:8080` | Only DNS and ports 80 and 443 are open. |

## See what a job requests

Almost everything is encrypted, so the name of a host is often all that monitoring can show. `tls_visibility: all` shows each request, without blocking anything:

```yaml
version: 1
mode: monitor
tls_visibility: all
https:
  - { host: registry.npmjs.org, methods: [GET], paths: ["/left-pad*"] }
```

```yaml
- name: Use some tools
  run: |
    npm view is-odd version
    curl -s -d "$DATA" "https://example.com/collect?id=1"
```

**Requests by step** in the summary has those that can send data first:

| Step | Program | Host | Request |
| --- | --- | --- | --- |
| Use some tools | `curl` | `example.com` | `POST` `/collect` |
| Use some tools | `node` | `registry.npmjs.org` | `GET` `/is-odd` |

The query string, the headers and the body aren't recorded. **Requests that enforce mode would block** has what the policy's rules don't cover:

| Step | Program | Request | Reason |
| --- | --- | --- | --- |
| Use some tools | `node` | `registry.npmjs.org` `GET /is-odd` | The policy doesn't allow this method and path. |

Some connections can't be read, such as those of containers. They work as usual, and **Connections that stayed encrypted** says why:

| Step | Program | Host | Reason |
| --- | --- | --- | --- |
| Test | `java` | `repo.example.com` | This Java program has its own list of certificates. |

[Troubleshooting](../troubleshooting.md#a-connection-stayed-encrypted) has the other reasons. To leave a host encrypted from the start, put it under `dns`, as in [ci-policy-monitor.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/local/ci-policy-monitor.yml).

## Allow only some requests

Anyone can create a bucket on a public object store, so its hostname alone says little. Under `https`, ci-guard decrypts the traffic and checks each request:

```yaml
https:
  - host: storage.googleapis.com
    methods: [GET, HEAD]
    paths: ["/example-org-artifacts/*"]
```

```yaml
- name: Upload to another bucket
  run: echo "$DATA" | curl -s -T - https://storage.googleapis.com/another-bucket/file
```

| Step | Program | Destination | Reason |
| --- | --- | --- | --- |
| Upload to another bucket | `curl` | `storage.googleapis.com` `PUT /another-bucket/file` | The policy doesn't allow this method and path. |

`github.com` and `api.github.com` have such limits without any setting: a job can read everything, but write only to its own repository. To let it [push to another one](../troubleshooting.md#pushing-to-another-repository-fails), list that repository's paths.

## Block hosts for every job

`settings.yml` applies to every job, whatever its policy says, and in monitor mode too:

```yaml
version: 1
blocklist: ["*.ngrok.io", webhook.site]
enforce_unlisted_from: 2027-06-01
```

A job that no policy matches gets [the strict default](../reference/policy-file.md#the-strict-default). It only monitors until the date in `enforce_unlisted_from`.

## Give each job its own rules

In a repository's own `.github/ci-policy.yml`, `jobs` says what differs for a job. Here the tests can use Docker, and the job that publishes reaches one host only:

```yaml
version: 1
mode: enforce
dns: [registry.npmjs.org]
privileges: { sudo: false, docker: none }
jobs:
  ci.yml/integration:
    privileges: { docker: restricted }
  release.yml/publish:
    dns: [upload.example.com]
```

A package that runs in `publish` then can't even reach the npm registry:

| Step | Program | Destination | Reason |
| --- | --- | --- | --- |
| Install | `node` | `registry.npmjs.org` | The policy doesn't list this name. |

[Write a repository's policy](../guides/repository-policy.md) has the details. On a policy server, each job gets a file of its own:

```yaml
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/heads/main
  job: [publish]
```

## Give each kind of run its own policy

On a policy server, `match` says which jobs a policy is for. These are the most common cases, with one file for each:

```yaml
# Pushes to the main branch.
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
  event_name: [push]
```

```yaml
# Pull requests. They can change the workflow file, so allow them less.
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/pull/*
  event_name: [pull_request]
```

```yaml
# Releases from tags, but only if the job is in the platform team's workflow.
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
  job_workflow_ref: example-org/workflows/.github/workflows/publish.yml@refs/heads/main
```

The last one needs [the job's own identity token](../guides/policy-server.md#jobs-in-reusable-workflows) instead of a ticket.

If one job could match two files, the server refuses the whole set, so the order of files never matters.

## Let a repository limit itself further

With a policy server, a repository can still add `.github/ci-policy.yml` to its default branch. This one removes a host that the central policy allows, and asks for one that it doesn't:

```yaml
version: 1
mode: enforce
dns: [registry.npmjs.org, telemetry.example.com]
```

It can only tighten the central policy, so the new host stays blocked. The job summary lists `dns: telemetry.example.com` under **Requested in this repository's own policy, but not applied**. `ci-guard explain` says so before you push:

```text
Requested, not applied
  dns: telemetry.example.com, because the platform team's policy doesn't allow it
```

[Write a repository's policy](../guides/repository-policy.md#with-a-policy-server-or-a-maximum-policy) has the details.
