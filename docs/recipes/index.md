---
title: Recipes
nav_order: 4
has_children: true
has_toc: false
---

# Recipes

A complete workflow and policy for the tools that you use. Copy both, and put your own names in.

| For | Recipes |
| --- | --- |
| Node.js | [npm](node.md#npm), [Yarn](node.md#yarn), [pnpm](node.md#pnpm) |
| Python | [pip](python.md#pip), [uv](python.md#uv), [Poetry](python.md#poetry) |
| Java | [Maven](java.md#maven), [Gradle](java.md#gradle) |
| Other languages | [Go](go.md), [Rust](rust.md), [.NET](dotnet.md), [Ruby](ruby.md), [PHP](php.md) |
| Browser tests | [Playwright](browser-tests.md#playwright), [Cypress](browser-tests.md#cypress) |
| Containers | [Build and push an image](containers.md#build-and-push-an-image), [test with a database](containers.md#test-with-a-database) |
| GitHub | [Releases](github.md#create-a-release), [Pages](github.md#deploy-to-pages), [CodeQL](github.md#scan-with-codeql) |
| Publishing | [npm](publish.md#npm), [PyPI](publish.md#pypi) |
| Infrastructure | [Terraform](terraform.md), [AWS](aws.md), [Google Cloud](google-cloud.md), [Azure](azure.md), [Kubernetes](kubernetes.md) |

## Use a recipe

The recipes are written for a [policy server](../guides/policy-server.md). They also work [without one](#without-a-policy-server).

1. **Add ci-guard to the workflow.** Copy the recipe's workflow, or change yours: put the ci-guard step before all others, and add `id-token: write` to `permissions`.
2. **Add the policy** to the folder that the policy server reads. Replace `example-org/api`, the name of the workflow file and the branch. `gh api repos/OWNER/REPO --jq .id` prints the number for `repository_id`.
3. **Monitor first.** Set `mode: monitor` and run the workflow. The job summary lists what the policy doesn't allow yet under **Names outside the policy**. Add what the job needs.
4. **Set `mode: enforce`.** [Move a workflow to enforce mode](../guides/enforce.md) has more on this step.

Pull requests need a second file, because they run from another ref. It can have the same hosts, with this `match`:

```yaml
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/pull/*
  event_name: [pull_request]
```

## Combine recipes

A policy covers all jobs of a workflow file. To keep them apart, make a file for each and add [`job`](../reference/policy-file.md#match) under `match`. If one job uses several tools, put the hosts of all their recipes in its policy. If two recipes have different values for `docker`, take the one that allows more.

## Without a policy server

Save the policy as [`.github/ci-policy.yml`](../guides/repository-policy.md) on the repository's default branch, without `match`. If the repository has other workflows, put it under [`jobs`](../guides/repository-policy.md#give-jobs-their-own-rules) instead, for example as `build.yml/*`. The workflow then uses `georgejenkins/ci-guard`, and needs `id-token: write` only if it logs in somewhere with it. In [standalone mode](../guides/standalone.md), `maximum-policy.yml` has to allow the same hosts.

## How they are tested

Every change to a recipe runs on GitHub's `ubuntu-24.04` runners, in monitor mode and in enforce mode, with a small project for each. The test fails if a step fails, if there is an alert, or if anything is blocked that the page doesn't mention. Steps that publish or deploy are replaced by requests that the service refuses, so the hosts are tested but not the result.
