---
title: Terraform
parent: Recipes
nav_order: 13
---

# Terraform

## Plan and apply

Providers by HashiCorp come from `releases.hashicorp.com`, and most others from GitHub, which every job can read.

`.github/workflows/terraform.yml`:

```yaml
name: terraform
on:
  push:
    branches: [main]
permissions:
  contents: read
  id-token: write # the server needs to know which job this is
env:
  CHECKPOINT_DISABLE: 1 # don't look for new versions
jobs:
  terraform:
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: hashicorp/setup-terraform@dfe3c3f87815947d99a8997f908cb6525fc44e9e # v4.0.1
      - run: terraform init -input=false
      - run: terraform plan -input=false -out=plan
      - run: terraform apply -input=false plan
```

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

Add the hosts of what your configuration manages and of its state, such as those for [AWS](aws.md), [Google Cloud](google-cloud.md) or [Azure](azure.md).
