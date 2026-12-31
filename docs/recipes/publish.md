---
title: Publish packages
parent: Recipes
nav_order: 12
---

# Publish packages

Both recipes use trusted publishing: the registry accepts the job's identity, so there is no token to steal.

Tools and packages by others run in the `build` job, which can't publish. The `publish` job only uploads the result. Two things keep them apart:

- **A GitHub environment.** Every step of `build` can request an identity too. The registry refuses it, because only `publish` has the environment. [Set it up](index.md#jobs-that-log-in-or-publish) before the first release.
- **A policy for each job.** Only the one for `publish` allows uploads. This needs ci-guard `v0.4.0` or later.

A malicious step in `build` can still change the package itself. If you require an approval for the environment, someone can look at the artifact first.

## npm

`.github/workflows/release.yml`:

```yaml
name: release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
  id-token: write # the server needs to know which job this is
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 24
          package-manager-cache: false # other jobs can write to the cache
      - run: npm ci --no-audit
      - run: npm run build
      - run: npm pack
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: package
          path: "*.tgz"
  publish:
    needs: build
    runs-on: ubuntu-24.04
    environment: npm
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 24
          registry-url: https://registry.npmjs.org
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: package
      - run: npm publish ./*.tgz --access public
```

The policy for `publish` covers only your own packages:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
  job: [publish]
mode: enforce
https:
  - host: registry.npmjs.org
    paths:
      - /@example-org/*
      - /-/npm/v1/oidc/token/exchange/package/@example-org/*
      - /-/package/@example-org/* # whether the package is public, and so gets a provenance
# npm signs where the package was built, and publishes that.
dns: [fulcio.sigstore.dev, rekor.sigstore.dev, tuf-repo-cdn.sigstore.dev]
privileges: { sudo: false, docker: none }
kill_on: [runner-memory-access, action-changed]
```

The policy for `build` is the one for [Node.js](node.md#npm) with this `match`:

```yaml
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
  job: [build]
```

On npmjs.com, add a trusted publisher to the package, with the workflow `release.yml` and the environment `npm`, and allow it to run `npm publish`. The environment is optional in that form. Without it, npm accepts the identity of `build` too.

## PyPI

`.github/workflows/release.yml`:

```yaml
name: release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
  id-token: write # the server needs to know which job this is
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2
      - run: uv build
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: package
          path: dist
  publish:
    needs: build
    runs-on: ubuntu-24.04
    environment: pypi
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: package
          path: dist
      - run: uv publish --trusted-publishing always
```

The policy for `publish`:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
  job: [publish]
mode: enforce
dns: [releases.astral.sh]
https:
  - host: upload.pypi.org
    paths: ["/legacy/", "/_/oidc/*"]
privileges: { sudo: false, docker: none }
kill_on: [runner-memory-access, action-changed]
```

The policy for `build` is the one for [uv](python.md#uv) with this `match`:

```yaml
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
  job: [build]
```

On pypi.org, add a trusted publisher to the project, with the workflow `release.yml` and the environment `pypi`.

PyPI has one address for the uploads of all projects, so a step in `publish` could upload to another project with a token of its own. Don't add steps there that run other people's code.
