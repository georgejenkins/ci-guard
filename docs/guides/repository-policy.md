---
title: Write a repository's policy
parent: Guides
nav_order: 1
---

# Write a repository's policy

Put the rules for a repository's jobs in `.github/ci-policy.yml` on its default branch. ci-guard reads the file before a job's first step, so you need neither a server nor a copy of the action:

```yaml
version: 1
mode: monitor
dns: [registry.npmjs.org]
https:
  - host: api.github.com
    methods: [GET]
    paths: ["/repos/example-org/api/*"]
privileges: { sudo: false, docker: none }
```

Start with `mode: monitor`. The job summary then lists what the policy doesn't allow. Once only things are left that you want to block, write `mode: enforce`. [Move a workflow to enforce mode](enforce.md) has the steps.

Most connections are encrypted, so the summary has only their hosts. To see the method and path of each request while you monitor, add [`tls_visibility`](../reference/policy-file.md#tls_visibility), as in [ci-policy-monitor.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/local/ci-policy-monitor.yml):

```yaml
version: 1
mode: monitor
tls_visibility: all
```

| If the file | Then the job |
| --- | --- |
| is on the default branch | gets its rules. A field that you leave out has [its usual value](../reference/policy-file.md#fields), which for `mode` is `enforce`. |
| doesn't exist | is only monitored |
| isn't valid, or can't be read | fails |

In a private repository, the job needs this permission to read the file:

```yaml
permissions:
  contents: read
```

This needs ci-guard `v0.4.0` or later. Older releases don't look for the file, and only monitor.

## Give jobs their own rules

Tests may need containers, while the job that publishes should reach one host and nothing else. Under `jobs`, write what differs for a job:

```yaml
version: 1
mode: enforce
https:
  - { host: registry.npmjs.org, methods: [GET, HEAD] }
privileges: { sudo: false, docker: none }

jobs:
  ci.yml/test:
    privileges: { docker: restricted }
  release.yml/publish:
    https:
      - { host: uploads.github.com, methods: [POST], paths: ["/repos/example-org/api/releases/*"] }
  nightly.yml/*:
    mode: monitor
```

- The name is the workflow's file in `.github/workflows` and the job's ID, which is its key under `jobs:` in that file. `nightly.yml/*` is for all jobs of a workflow that have no entry of their own.
- An entry replaces the fields that it names. The rest comes from the top of the file. Here `publish` can't reach `registry.npmjs.org`. `test` still can, and still has no `sudo`.
- A job without an entry gets what is at the top, so put the strictest rules there.

All steps of a job share its rules. To give a step less, such as one that holds a token, move it to a job of its own.

[Rules for single jobs](../reference/policy-file.md#jobs) has the details, such as which name a job in a reusable workflow has.

## Check it

With [the `ci-guard` command](../reference/cli.md), `validate` finds mistakes, and entries for jobs that don't exist. `explain` shows what a job gets:

```console
$ ci-guard validate .github/ci-policy.yml
$ ci-guard explain --repository example-org/api --job release.yml/publish
```

```text
Central policy: none, so nothing limits the repository's own
Repository's own policy: .github/ci-policy.yml
Its entry release.yml/publish sets https. The rest is from the top of the file.

Settings
  mode                   enforce                  .github/ci-policy.yml
  sudo                   off                      .github/ci-policy.yml
  docker                 none                     .github/ci-policy.yml
...
Hosts that can be reached
  uploads.github.com     POST on /repos/example-org/api/releases/*   .github/ci-policy.yml
```

An invalid file fails every job of the repository, so run `validate` on pull requests that change it, as in [check-ci-policy.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/check-ci-policy.yml).

## Who can change the rules

ci-guard reads the file through GitHub's API and always from the default branch, before the first step. A step, a branch or a pull request that edits the file therefore doesn't change its own run. The new rules apply to jobs that start after the change is on the default branch.

- **Whoever can push to the default branch can loosen the rules for later jobs.** That includes a job with `contents: write`. [Protect the branch](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches), so that a change needs a review.
- **Whoever can change a workflow file can leave ci-guard out**, or give a job the ID of another. The rules limit what a job's steps do, and not the people who write the workflow.

To set rules that a repository can't loosen, use one of these:

- [A policy server](policy-server.md), which also keeps a history and notices jobs that skip ci-guard.
- [A maximum policy](standalone.md) in your own copy of the action.

## With a policy server or a maximum policy

The file, with its entries for jobs, can then only tighten the platform team's rules. Fields that you leave out change nothing, and a host that the platform team doesn't allow stays blocked. This goes for `dns` and `https` separately: if you only list hosts under `https`, add `dns: []` to lose those that the platform team has under `dns`. The file can name [more files with credentials](../reference/policy-file.md#credentials) and [more risky settings](../reference/policy-file.md#risky_settings) to watch for, but not make an alert go away. It can also turn [`tls_visibility`](../reference/policy-file.md#tls_visibility) on, but not off.

What it asks for beyond that shows in the job summary under **Requested in this repository's own policy, but not applied**. [How the two are merged](../reference/policy-file.md#how-a-repositorys-policy-is-merged) has the details. To see the result, give `explain` the central policies too:

```console
$ ci-guard explain --policies policies --repository example-org/api --repository-id 456789 \
    --workflow-ref example-org/api/.github/workflows/build.yml@refs/heads/main --job test
```

A policy server reads the file from the base branch of a pull request instead of the default branch.
