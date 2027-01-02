---
title: Google Cloud
parent: Recipes
nav_order: 15
---

# Google Cloud

{: .note }
> This policy starts in monitor mode, because the hosts depend on your project and its services. After a run, compare it with what [`ci-guard suggest`](../guides/enforce.md#2-suggest-a-policy) prints, and then set `mode: enforce`.

## Trust only this job

Give the roles that the deployment needs to this principal, and not to one for the whole repository:

```text
principal://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/github/subject/repo:example-org/api:environment:production
```

The provider has to map `google.subject` to `assertion.sub`. [Jobs that log in or publish](index.md#jobs-that-log-in-or-publish) shows how to set up the environment, and what the subject is in newer repositories.

## Deploy to Cloud Run

Anyone can push to Artifact Registry with an account of their own, so the policy only allows your project's part of it.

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
      id-token: write # Google Cloud accepts this job's identity
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: google-github-actions/auth@9f7340860df7cdfaba9f643d21e26ff0024a5e77 # v3.1.0
        with:
          project_id: example-project
          workload_identity_provider: projects/123456789/locations/global/workloadIdentityPools/github/providers/api
      - run: gcloud auth configure-docker europe-west1-docker.pkg.dev --quiet
      - run: docker build --tag "europe-west1-docker.pkg.dev/example-project/api/api:$GITHUB_SHA" --push .
      - run: gcloud run deploy api --region europe-west1 --image "europe-west1-docker.pkg.dev/example-project/api/api:$GITHUB_SHA"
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
  - sts.googleapis.com
  - iamcredentials.googleapis.com
  - run.googleapis.com
  - serviceusage.googleapis.com
https:
  - host: europe-west1-docker.pkg.dev
    paths: ["/v2/", "/v2/token", "/v2/example-project/*"]
privileges: { sudo: false, docker: build }
kill_on: [runner-memory-access, action-changed]
```

`gcloud` looks for `metadata.google.internal` to find out whether it runs on Google Cloud. That stays blocked, and `gcloud` works without it.
