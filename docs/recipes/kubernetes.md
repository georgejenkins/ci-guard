---
title: Kubernetes
parent: Recipes
nav_order: 17
---

# Kubernetes

## Deploy with Helm

ci-guard only lets HTTPS through on port 443, which EKS, GKE and AKS use. A cluster whose API is on another port, such as 6443, can't be reached in enforce mode.

`.github/workflows/deploy.yml`:

{% raw %}
```yaml
name: deploy
on:
  push:
    branches: [main]
permissions:
  contents: read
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
      id-token: write # AWS accepts this job's identity
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: aws-actions/configure-aws-credentials@789683517d297d8e6dae7a179e3ab5483a61a739 # v6.3.3
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy-api
          aws-region: eu-west-1
      - run: aws eks update-kubeconfig --name main
      - run: helm upgrade --install api ./chart --atomic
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
  - sts.eu-west-1.amazonaws.com
  - eks.eu-west-1.amazonaws.com
  # The cluster's API server, from: aws eks describe-cluster --name main
  - 0123456789abcdef0123456789abcdef.gr7.eu-west-1.eks.amazonaws.com
privileges: { sudo: false, docker: none }
kill_on: [runner-memory-access, action-changed]
```

- List the API server under `dns`, not under `https`. `kubectl` and Helm trust only the cluster's own certificate, so they refuse a decrypted connection.
- The role should [trust only this job](aws.md#trust-only-this-job).
- For a chart from a repository, add its host. Charts on GitHub Pages are at a name such as `example-org.github.io`.
