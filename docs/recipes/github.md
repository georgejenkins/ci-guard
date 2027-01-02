---
title: GitHub features
parent: Recipes
nav_order: 11
---

# GitHub features

These need few hosts or none, because every job can write to its own repository.

## Create a release

Tools and packages by others run in the `build` job, whose token can only read. The `release` job's token can write to the repository, so that job only uploads the result. Files of a release go to a host of their own.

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
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: files
          path: dist
  release:
    needs: [guard, build]
    runs-on: ubuntu-24.04
    permissions:
      contents: write
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: files
          path: dist
      - run: gh release create "$GITHUB_REF_NAME" dist/* --generate-notes
        env:
          GH_TOKEN: ${{ github.token }}
          GH_TELEMETRY: "false" # it goes to another host
          GH_REPO: ${{ github.repository }}
```
{% endraw %}

The policy for `release`:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
  job: [release]
mode: enforce
https:
  - host: uploads.github.com
    methods: [POST]
    paths: ["/repos/example-org/api/releases/*"]
privileges: { sudo: false, docker: none }
# This job can change the repository, so end it as soon as one of these is seen.
kill_on: [runner-memory-access, action-changed]
```

The policy for `build` is the one for [Node.js](node.md#npm) with this `match`:

```yaml
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
  job: [build]
```

## Deploy to Pages

`.github/workflows/pages.yml`:

{% raw %}
```yaml
name: pages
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
  build:
    needs: guard
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/upload-pages-artifact@184611a949513b20f61dfa428290541c8711cfdf # v5.0.1
        with:
          path: site
  deploy:
    needs: [guard, build]
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      pages: write
      id-token: write # Pages accepts this job's identity
    environment:
      name: github-pages
      url: ${{ steps.deploy.outputs.page_url }}
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346 # v5.0.1
        id: deploy
```
{% endraw %}

The policy covers both jobs:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/pages.yml@refs/heads/main
mode: enforce
# No hosts beyond those that every job can reach.
dns: []
privileges: { sudo: false, docker: none }
```

If a tool makes the site, run it in `build`, because `deploy` can change what the site shows. Then give `build` [a policy of its own](index.md#combine-recipes) with the hosts of that tool, such as those for [Node.js](node.md) or [Ruby](ruby.md).

## Scan with CodeQL

`.github/workflows/codeql.yml`:

{% raw %}
```yaml
name: codeql
on:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write
jobs:
  guard:
    permissions:
      id-token: write
    uses: example-org/ci-guard/.github/workflows/identify.yml@<commit SHA>
  codeql:
    needs: guard
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
        with:
          ticket: ${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: github/codeql-action/init@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          languages: javascript-typescript
      - uses: github/codeql-action/analyze@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/codeql.yml@refs/heads/main
mode: enforce
https:
  # On the default branch, the action also stores the database that it made.
  - host: uploads.github.com
    methods: [POST]
    paths: ["/repos/example-org/api/code-scanning/codeql/databases/*"]
privileges: { sudo: false, docker: none }
```

For a compiled language, add the hosts that its build needs.
