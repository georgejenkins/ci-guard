---
title: Use Docker
parent: Examples
nav_order: 4
---

# Use Docker

## Build and push an image

With the default, `docker: build`, `docker build` works and `docker run` doesn't. The policy needs the registries, and the hosts that serve their layers:

```yaml
version: 1
mode: enforce
dns: [ghcr.io, pkg-containers.githubusercontent.com]
privileges: { docker: build }
```

```yaml
- run: docker build --tag ghcr.io/example-org/api:latest --push .
```

A step that tries to start a container gets this answer:

```text
ci-guard: this job's policy doesn't allow containers. It can only build, pull and push images.
```

For images from Docker Hub, and `RUN` steps that need `github.com`, see [image.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/image.yml) and [Build an image](../guides/containers.md#build-an-image).

## Run containers

Service containers, `docker run` and `docker compose` need `restricted` in the policy. A container can then reach the same hosts as a step.

```yaml
version: 1
mode: enforce
dns: [registry.npmjs.org, ghcr.io, pkg-containers.githubusercontent.com]
privileges: { docker: restricted }
```

```yaml
- run: docker compose up --detach --wait
- run: npm run test:integration
```

What would give a container more access to the VM is still refused. For `docker run --privileged`, the answer is:

```text
ci-guard: this job's policy doesn't allow this Docker request: this value of --privileged isn't allowed, because it can weaken what keeps a container apart from the VM.
```

## Use a job container

A job that needs packages which the runner's image doesn't have can bring them in a container, instead of installing them with `sudo`:

```yaml
jobs:
  build:
    runs-on: ubuntu-24.04
    container: ghcr.io/example-org/build-tools:1
    steps:
      - uses: georgejenkins/ci-guard@<commit SHA>
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - run: make
```

This needs `docker: restricted` too, and the container has to run as root. The policy can't have a wildcard under `https`.
