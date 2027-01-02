---
title: Terraform
parent: Recipes
nav_order: 13
---

# Terraform

## Plan and apply

Providers by HashiCorp come from `releases.hashicorp.com`, and most others from GitHub, which every job can read.

`.github/workflows/terraform.yml`:

{% raw %}
```yaml
name: terraform
on:
  push:
    branches: [main]
permissions:
  contents: read
env:
  CHECKPOINT_DISABLE: 1 # don't look for new versions
jobs:
  guard:
    permissions:
      id-token: write
    uses: example-org/ci-guard/.github/workflows/identify.yml@<commit SHA>
  terraform:
    needs: guard
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: hashicorp/setup-terraform@dfe3c3f87815947d99a8997f908cb6525fc44e9e # v4.0.1
      - run: terraform init -input=false -lockfile=readonly
      - run: terraform plan -input=false -out=plan
      - run: terraform apply -input=false plan
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/terraform.yml@refs/heads/main
mode: enforce
dns:
  - registry.terraform.io
  - releases.hashicorp.com
privileges: { sudo: false, docker: none }
kill_on: [runner-memory-access, action-changed]
```

Commit `.terraform.lock.hcl`. A provider runs with all that the job can do, and with `-lockfile=readonly` one that isn't in that file fails. If you made the file on macOS or Windows, `terraform providers lock -platform=linux_amd64` adds the checksums that the runner needs.

Add the hosts of what your configuration manages and of its state, such as those for [AWS](aws.md), [Google Cloud](google-cloud.md) or [Azure](azure.md). To log in with the job's identity, give the job `id-token: write` beside `contents: read`, and let the account [trust only this job](index.md#jobs-that-log-in-or-publish).
