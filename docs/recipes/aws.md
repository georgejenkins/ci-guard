---
title: AWS
parent: Recipes
nav_order: 14
---

# AWS

Most AWS hostnames have the service and the region in them. Allow those that the job uses instead of `*.amazonaws.com`, where anyone can have a server or a bucket.

{: .note }
> This policy starts in monitor mode, because the hosts depend on your account and its services. After a run, compare it with what [`ci-guard suggest`](../guides/enforce.md#2-suggest-a-policy) prints, and then set `mode: enforce`.

## Trust only this job

In the trust policy of the role, use this as the `Condition`:

```json
{
  "StringEquals": {
    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
    "token.actions.githubusercontent.com:sub": "repo:example-org/api:environment:production"
  }
}
```

With `ref:refs/heads/main` in place of the environment, every job on `main` that has `id-token: write` could use the role, and so could every package that it installs. [Jobs that log in or publish](index.md#jobs-that-log-in-or-publish) shows how to set up the environment, and what `sub` is in newer repositories.

## Deploy a static site

The bucket's name is part of the hostname. ci-guard decrypts these requests, because a program could otherwise ask the same server for another bucket.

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
          role-to-assume: arn:aws:iam::123456789012:role/deploy-site
          aws-region: eu-west-1
      - run: aws s3 sync dist s3://example-org-site --delete
      - run: aws cloudfront create-invalidation --distribution-id E1EXAMPLE --paths "/*"
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/deploy.yml@refs/heads/main
mode: monitor
dns: [sts.eu-west-1.amazonaws.com]
https:
  - host: example-org-site.s3.eu-west-1.amazonaws.com
  - host: cloudfront.amazonaws.com
    methods: [POST]
    paths: ["/2020-05-31/distribution/E1EXAMPLE/invalidation"]
privileges: { sudo: false, docker: none }
kill_on: [runner-memory-access, action-changed]
```

## Push an image and deploy it to ECS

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
      - name: Log in
        run: aws ecr get-login-password | docker login --username AWS --password-stdin "$REGISTRY"
        env:
          REGISTRY: 123456789012.dkr.ecr.eu-west-1.amazonaws.com
      - run: docker build --tag 123456789012.dkr.ecr.eu-west-1.amazonaws.com/api:latest --push .
      - run: aws ecs update-service --cluster main --service api --force-new-deployment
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
  - api.ecr.eu-west-1.amazonaws.com
  - ecs.eu-west-1.amazonaws.com
  - 123456789012.dkr.ecr.eu-west-1.amazonaws.com
  # ECR serves layers from this bucket, which belongs to AWS.
  - prod-eu-west-1-starport-layer-bucket.s3.eu-west-1.amazonaws.com
privileges: { sudo: false, docker: build }
kill_on: [runner-memory-access, action-changed]
```

If the Dockerfile starts from an image on Docker Hub, add [its hosts](containers.md#build-and-push-an-image) too.
