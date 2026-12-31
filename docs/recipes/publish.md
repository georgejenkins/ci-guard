---
title: Publish packages
parent: Recipes
nav_order: 12
---

# Publish packages

Both recipes use trusted publishing: the registry accepts the job's identity, so there is no token to steal.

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
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 24
      - run: npm ci --no-audit
      - run: npm run build
      - run: npm pack
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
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
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 24
          registry-url: https://registry.npmjs.org
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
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

Tools that build a package run in a job that can't publish. On pypi.org, name `release.yml` as the trusted publisher with the environment `pypi`. Then PyPI refuses the identity of the `build` job, because only `publish` has that environment.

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

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
mode: enforce
dns: [pypi.org, files.pythonhosted.org, releases.astral.sh]
https:
  - host: upload.pypi.org
    methods: [POST]
    paths: ["/legacy/"]
privileges: { sudo: false, docker: none }
kill_on: [runner-memory-access, action-changed]
```

The policy covers both jobs, and PyPI has one address for the uploads of all projects. A malicious step could bring a token of its own and upload what it found to its own project. GitHub's settings for the environment can require an approval before `publish` runs.
