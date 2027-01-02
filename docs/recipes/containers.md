---
title: Containers
parent: Recipes
nav_order: 10
---

# Containers

## Build and push an image

This builds from an image on Docker Hub and pushes to GitHub's registry. Anyone can push to that registry, so the policy only allows your organization's part of it.

`.github/workflows/image.yml`:

{% raw %}
```yaml
name: image
on:
  push:
    branches: [main]
permissions:
  contents: read
  packages: write
jobs:
  guard:
    permissions:
      id-token: write
    uses: example-org/ci-guard/.github/workflows/identify.yml@<commit SHA>
  image:
    needs: guard
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Log in
        env:
          TOKEN: ${{ github.token }}
        run: printf %s "$TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
      - run: docker build --tag "ghcr.io/example-org/api:$GITHUB_SHA" --push .
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/image.yml@refs/heads/main
mode: enforce
dns:
  - registry-1.docker.io
  - auth.docker.io
  # Docker Hub serves layers from one of these, by where the runner is.
  - production.cloudfront.docker.com
  - production.cloudflare.docker.com
  - docker-images-prod.s3.dualstack.us-east-1.amazonaws.com
https:
  - host: ghcr.io
    paths: ["/token", "/v2/", "/v2/example-org/*"]
  # For RUN npm ci in the Dockerfile. It can install packages, but not publish any.
  - host: registry.npmjs.org
    methods: [GET, HEAD]
build_proxy: true
privileges: { sudo: false, docker: build }
kill_on: [runner-memory-access, action-changed]
```

- Leave out `docker/setup-buildx-action`. `docker build` already uses BuildKit, [without root](../guides/containers.md#build-an-image).
- With [`build_proxy`](../guides/containers.md#build-an-image), `RUN` steps can reach hosts under `https`. The job log then shows the URLs that they request, with their query strings. Without it, list what they need under `dns`.

## Test with a database

GitHub starts the service before the first step, so its image needs no host in the policy. The steps reach it on `localhost`.

`.github/workflows/test.yml`:

{% raw %}
```yaml
name: test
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
  test:
    needs: guard
    runs-on: ubuntu-24.04
    services:
      postgres:
        image: postgres:17
        env:
          POSTGRES_PASSWORD: test
        ports: ["5432:5432"]
        options: --health-cmd pg_isready --health-interval 5s --health-retries 10
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 22
          cache: npm
      - run: npm ci --no-audit
      - run: npm test
        env:
          DATABASE_URL: postgres://postgres:test@localhost:5432/postgres
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/test.yml@refs/heads/main
mode: enforce
# Steps can install packages, but not publish any.
https:
  - host: registry.npmjs.org
    methods: [GET, HEAD]
privileges: { sudo: false, docker: restricted }
```

If a step starts containers itself, for example with `docker compose` or Testcontainers, add [the registry of their images](../guides/containers.md#build-an-image).
