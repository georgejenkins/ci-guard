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

1. **Add ci-guard to the workflow.** Copy the recipe's workflow, or change yours: add the `guard` job, and in each other job `needs: guard` and the ci-guard step with its ticket, before all other steps. [The server's guide](../guides/policy-server.md#5-add-a-guard-job-to-each-workflow) explains these lines.
2. **Add the policy** to the folder that the policy server reads. Replace `example-org/api`, the name of the workflow file and the branch. `gh api repos/OWNER/REPO --jq .id` prints the number for `repository_id`.
3. **Monitor first.** Set `mode: monitor` and run the workflow. The job summary lists what the policy doesn't allow yet under **Names outside the policy**. With [`tls_visibility: true`](../reference/policy-file.md#tls_visibility), it also checks the methods and paths under `https`, and lists the others under **Requests that enforce mode would block**. Add what the job needs.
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

## Jobs that log in or publish

Cloud accounts and registries accept the identity token of a job that has `id-token: write`. Every step of that job can then request an identity, for any service. It could also print the identity to the job's log, for someone else to use. So don't rely on the policy alone, and make sure that only the job that is meant to log in can do it:

1. **Give only that job the permission.** Under the workflow's own `permissions`, `id-token: write` would be for every job. ci-guard doesn't need it there, because the `guard` job has its own.
2. **Keep that job small.** Install packages and run builds in another job, and hand over the result as an artifact.
3. **Give it an environment**, such as `environment: production`. In the repository's settings, create it under **Environments** before the first run, because GitHub otherwise makes one without rules.
4. **Limit the environment** to the branch or the tags that you deploy from, under **Deployment branches and tags**. Otherwise anyone who can push a branch can use it. You can also require an approval there.
5. **Name the environment on the other side**: in the registry's form for trusted publishers, or in the subject that the cloud account trusts, which is `repo:example-org/api:environment:production`.

In repositories created, renamed or transferred after July 15, 2026, the subject has the numbers of the owner and the repository too, as in `repo:example-org@123456/api@456789:environment:production`. [GitHub's reference](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims) has the details. In a private repository, environments need a paid plan.

## Without a policy server

Save the policy as [`.github/ci-policy.yml`](../guides/repository-policy.md) on the repository's default branch, without `match`. If the repository has other workflows, put it under [`jobs`](../guides/repository-policy.md#give-jobs-their-own-rules) instead, for example as `build.yml/*`. If a recipe has a policy for each job, make an entry for each, such as `release.yml/publish`. The workflow then uses `georgejenkins/ci-guard`. Leave out the `guard` job, and `needs: guard` and `ticket` in the others. In [standalone mode](../guides/standalone.md), `maximum-policy.yml` has to allow the same hosts.
