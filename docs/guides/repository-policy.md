---
title: Tighten a repository's own rules
parent: Guides
nav_order: 4
---

# Tighten a repository's own rules

A repository can limit its jobs further than the platform team's policy does. Add `.github/ci-policy.yml` to its default branch:

```yaml
version: 1
mode: enforce
dns: [registry.npmjs.org]
https:
  - host: api.github.com
    methods: [GET]
    paths: ["/repos/example-org/api/*"]
```

It has the same fields as a central policy, without `match`. Fields that you leave out change nothing. It can only tighten: a host that the central policy doesn't allow stays blocked. It can name [more files with credentials](../reference/policy-file.md#credentials) and [more risky settings](../reference/policy-file.md#risky_settings) to watch for, but not make an alert go away.

## Check it

With [the `ci-guard` command](../reference/cli.md), `validate` finds mistakes. `explain` shows what a job gets, and where each part comes from:

```console
$ ci-guard validate .github/ci-policy.yml
$ ci-guard explain --policies policies --repository example-org/api --repository-id 456789 \
    --workflow-ref example-org/api/.github/workflows/build.yml@refs/heads/main
```

```text
Settings
  mode             enforce                              .github/ci-policy.yml (build.yml says monitor)
  sudo             off                                  build.yml
  docker           build                                build.yml
...
Hosts that can be reached
  registry.npmjs.org   any request                      build.yml
  api.github.com       GET on /repos/example-org/api/*  build.yml, narrowed by .github/ci-policy.yml
```

An invalid file fails every job of the repository, so run `validate` on pull requests that change it, as in [check-ci-policy.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/check-ci-policy.yml).

## When a change takes effect

ci-guard reads the file through GitHub's API, from the default branch, or from the base branch of a pull request. A pull request that edits the file therefore doesn't change its own run. The new rules apply once it is merged. In standalone mode it is always the default branch.

What the file asks for beyond the central policy shows in the job summary under **Requested in this repository's own policy, but not applied**. [How the two are merged](../reference/policy-file.md#how-a-repositorys-policy-is-merged) has the details.
