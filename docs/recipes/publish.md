---
title: Publish packages
parent: Recipes
nav_order: 12
---

# Publish packages

Both recipes use trusted publishing: the registry accepts the job's identity, so there is no token to steal. ci-guard keeps the job from sending anything elsewhere.

## npm

The job that publishes has a policy that covers only your own packages, and it doesn't install any others. That needs a workflow of its own, which the first one calls after the build.

`.github/workflows/release.yml`:

```yaml
name: release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
  id-token: write
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 24
      - run: npm ci --no-audit
      - run: npm run build
      - run: npm pack
      - uses: actions/upload-artifact@v7
        with:
          name: package
          path: "*.tgz"
  publish:
    needs: build
    uses: ./.github/workflows/publish.yml
```

`.github/workflows/publish.yml`:

```yaml
name: publish
on:
  workflow_call:
permissions:
  contents: read
  id-token: write
jobs:
  publish:
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: actions/setup-node@v7
        with:
          node-version: 24
          registry-url: https://registry.npmjs.org
      - uses: actions/download-artifact@v8
        with:
          name: package
      - run: npm publish *.tgz --access public
```

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
  job_workflow_ref: example-org/api/.github/workflows/publish.yml@refs/tags/v*
mode: enforce
https:
  - host: registry.npmjs.org
    paths: ["/@example-org/*", "/-/npm/v1/oidc/token/exchange/package/@example-org/*"]
# npm signs where the package was built, and publishes that.
dns: [fulcio.sigstore.dev, rekor.sigstore.dev, tuf-repo-cdn.sigstore.dev]
privileges: { sudo: false, docker: none }
kill_on: [runner-memory-access, action-changed]
```

The `build` job needs a policy too. It is the one for [Node.js](node.md#npm) with this `match`:

```yaml
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
  job_workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
```

On npmjs.com, name `release.yml` as the trusted publisher, because npm looks at the workflow that calls the other one.

## PyPI

Uploads go to a host of their own, so one job can build and publish.

`.github/workflows/release.yml`:

```yaml
name: release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
  id-token: write
jobs:
  release:
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10.4.2
      - run: uv build
      - run: uv publish --trusted-publishing always
```

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
mode: enforce
dns: [pypi.org, files.pythonhosted.org]
https:
  - host: upload.pypi.org
    methods: [POST]
    paths: ["/legacy/"]
privileges: { sudo: false, docker: none }
kill_on: [runner-memory-access, action-changed]
```
