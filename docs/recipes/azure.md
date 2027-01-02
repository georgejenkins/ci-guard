---
title: Azure
parent: Recipes
nav_order: 16
---

# Azure

{: .note }
> This policy starts in monitor mode, because the hosts depend on your account and its services. After a run, compare it with what [`ci-guard suggest`](../guides/enforce.md#2-suggest-a-policy) prints, and then set `mode: enforce`.

## Trust only this job

In the app registration, add a federated credential for GitHub with the entity type **Environment** and the name `production`. Its subject is then `repo:example-org/api:environment:production`. With the type **Branch**, every job on that branch that has `id-token: write` could log in, and so could every package that it installs.

[Jobs that log in or publish](index.md#jobs-that-log-in-or-publish) shows how to set up the environment, and what the subject is in newer repositories.

## Deploy to App Service

`.github/workflows/deploy.yml`:

{% raw %}
```yaml
name: deploy
on:
  push:
    branches: [main]
permissions:
  contents: read
env:
  AZURE_CORE_COLLECT_TELEMETRY: false
jobs:
  guard:
    permissions:
      id-token: write
    uses: example-org/ci-guard/.github/workflows/identify.yml@<commit SHA>
  deploy:
    needs: guard
    runs-on: ubuntu-24.04
    environment: production
    permissions:
      contents: read
      id-token: write # Azure accepts this job's identity
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: azure/login@dd104cccd42cbd608de2c6d3d0c5822097a29b4e # v3.1.1
        with:
          client-id: 00000000-0000-0000-0000-000000000000
          tenant-id: 00000000-0000-0000-0000-000000000000
          subscription-id: 00000000-0000-0000-0000-000000000000
      - run: zip -r app.zip dist
      - run: az webapp deploy --resource-group api --name example-org-api --src-path app.zip
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/deploy.yml@refs/heads/main
mode: monitor
dns:
  - login.microsoftonline.com
  - management.azure.com
  - example-org-api.scm.azurewebsites.net
privileges: { sudo: false, docker: none }
kill_on: [runner-memory-access, action-changed]
```

The Azure CLI looks for new versions at `azcliprod.blob.core.windows.net`. That stays blocked, and the CLI works without it.
