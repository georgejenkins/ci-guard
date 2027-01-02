---
title: Publish packages
parent: Recipes
nav_order: 12
---

# Publish packages

Both recipes use trusted publishing: the registry accepts the job's identity, so there is no token to steal.

Tools and packages by others run in the `build` job, which can't publish. The `publish` job only uploads the result. Three things keep them apart:

- **The permission.** Only `publish` has `id-token: write`, so no step of `build` can request an identity. The `guard` job has it too, but runs none of your code.
- **A GitHub environment.** The registry accepts only a job with the environment, so a changed workflow on a branch can't publish either. [Set it up](index.md#jobs-that-log-in-or-publish) before the first release.
- **A policy for each job.** Only the one for `publish` allows uploads.

A malicious step in `build` can still change the package itself. If you require an approval for the environment, someone can look at the artifact first.

## npm

`.github/workflows/release.yml`:

{% raw %}
```yaml
name: release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  guard:
    permissions:
      id-token: write
    uses: example-org/ci-guard/.github/workflows/identify.yml@<commit SHA>
  build:
    needs: guard
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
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
    needs: [guard, build]
    runs-on: ubuntu-24.04
    environment: npm
    permissions:
      contents: read
      id-token: write # npm accepts this job's identity
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 24
          registry-url: https://registry.npmjs.org
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: package
      - run: npm publish ./*.tgz --access public
```
{% endraw %}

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

On npmjs.com, add a trusted publisher to the package, with the workflow `release.yml` and the environment `npm`, and allow it to run `npm publish`. The environment is optional in that form. Without it, npm accepts every job of `release.yml` that has `id-token: write`, from any branch.

## PyPI

`.github/workflows/release.yml`:

{% raw %}
```yaml
name: release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  guard:
    permissions:
      id-token: write
    uses: example-org/ci-guard/.github/workflows/identify.yml@<commit SHA>
  build:
    needs: guard
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2
      - run: uv build
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: package
          path: dist
  publish:
    needs: [guard, build]
    runs-on: ubuntu-24.04
    environment: pypi
    permissions:
      contents: read
      id-token: write # PyPI accepts this job's identity
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: package
          path: dist
      - run: uv publish --trusted-publishing always
```
{% endraw %}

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
