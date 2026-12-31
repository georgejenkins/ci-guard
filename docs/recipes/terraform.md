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
jobs:
  terraform:
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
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
