---
title: Write and check policies
parent: Examples
nav_order: 6
---

# Write and check policies

These use [the `ci-guard` command](../reference/cli.md). The policy server's image has it too.

## Write a policy from earlier runs

After a few runs in monitor mode, `suggest` writes a policy that allows what they did. With `--programs`, it lists the programs too:

```console
$ docker exec ci-guard /ci-guard suggest --data /data --repository-id 456789 --programs \
    --workflow-ref example-org/api/.github/workflows/build.yml@refs/heads/main
```

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: "example-org/api/.github/workflows/build.yml@refs/heads/main"
mode: monitor
dns:
  - registry.npmjs.org # node; in Install
https:
  - host: example.org # curl; in Test; sometimes blocked
    methods: [GET]
    paths:
      - "/"
programs:
  allow:
    - "/usr/bin/bash" # in Install, Test
    - "/usr/bin/curl" # in Test
    - "/usr/local/bin/node" # in Install, Test
privileges: { user_namespaces: false }
```

Without a server, give it [reports that jobs saved](alerts.md#fail-a-job-on-any-alert): `ci-guard suggest report-1.json report-2.json`.

Under `https` are hosts whose requests were read. In monitor mode, that takes [`tls_visibility`](network.md#see-what-a-job-requests). Without it, ci-guard knows only the hosts, and lists them under `dns`.

## Check policies before they are used

The policy server refuses the whole set if one file is invalid, and an invalid `.github/ci-policy.yml` fails every job of its repository. `validate` finds mistakes and weak spots:

```console
$ ci-guard validate --central policies/*.yml
policies/build.yml:6:7: error: https://example.com: write a hostname without a scheme, such as example.com
policies/deploy.yml:7:3: warning: in a user namespace, a step can put any program at an allowed path; if no step needs one, add user_namespaces: false under privileges
policies/deploy.yml:7:25: warning: /opt/hostedtoolcache/* is in /opt/hostedtoolcache, where steps can put programs of their own
policies/deploy.yml: valid central policy
```

Run it in pull requests: [check-policies.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/check-policies.yml) is for the central policies, and [check-ci-policy.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/check-ci-policy.yml) for a repository's own.

## See what a job would get

For a repository without a policy server, `ci-guard explain --repository example-org/api --job ci.yml/test` prints what [its own policy](../guides/repository-policy.md) says for a job.

With central policies, `explain` merges them as the server does, and says where each part comes from:

```console
$ ci-guard explain --policies examples/central --local examples/local/ci-policy.yml \
    --repository example-org/api --repository-id 456789 \
    --workflow-ref example-org/api/.github/workflows/deploy.yml@refs/heads/main
```

This is a part of what it prints:

```text
Settings
  mode                   enforce                                                                deploy.yml
  docker                 none                                                                   deploy.yml
  user_namespaces        off                                                                    deploy.yml
  tetragon               proxy-only-egress, protect-secrets, hidden-programs, protect-actions   deploy.yml

Programs
  /usr/bin/bash               allowed   deploy.yml
  /usr/bin/git                allowed   deploy.yml
  the runner's own programs   allowed   needed by GitHub's runner

Hosts that can be reached
  registry.npmjs.org    any request                       deploy.yml
  api.github.com        GET on /repos/example-org/api/*   limits for GitHub's own hosts, narrowed by examples/local/ci-policy.yml
  codeload.github.com   any request                       needed by GitHub's runner
```

## Notice jobs that skip ci-guard

A pull request can remove ci-guard from its workflow. With the GitHub App's webhook, the server notices, and can cancel the run:

```console
$ docker run -d --name ci-guard ... ci-guard-server ... \
    --webhook-secret-file /webhook-secret --cancel-runs
```

The server's log then has:

```json
{"time":"2026-12-31T02:27:20Z","level":"ERROR","msg":"alert","repository":"example-org/api","job":"1798683840","attempt":"1","run":"https://github.com/example-org/api/actions/runs/9001","alert":"never-checked-in","from":"server","mode":"enforce","detail":"the job didn't ask for its policy. Its workflow may not start with ci-guard, or the runner isn't supported. Workflow: .github/workflows/build.yml, event: pull_request, central policy: pull-request.yml"}
```

[compose.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/compose.yml) has the complete setup, and [the guide](../guides/policy-server.md#notice-jobs-that-skip-ci-guard) says what the App needs.
