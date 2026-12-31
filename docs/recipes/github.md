---
title: GitHub features
parent: Recipes
nav_order: 11
---

# GitHub features

These need few hosts or none, because every job can write to its own repository.

## Create a release

Files of a release go to a host of their own.

`.github/workflows/release.yml`:

{% raw %}
```yaml
name: release
on:
  push:
    tags: ["v*"]
permissions:
  contents: write
  id-token: write # the server needs to know which job this is
jobs:
  release:
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      - run: npm ci --no-audit
      - run: npm run build
      - run: gh release create "$GITHUB_REF_NAME" dist/* --generate-notes
        env:
          GH_TOKEN: ${{ github.token }}
          GH_TELEMETRY: "false" # it goes to another host
          GH_REPO: ${{ github.repository }}
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/release.yml@refs/tags/v*
mode: enforce
https:
  - host: registry.npmjs.org
    methods: [GET, HEAD]
  - host: uploads.github.com
    methods: [POST]
    paths: ["/repos/example-org/api/releases/*"]
privileges: { sudo: false, docker: none }
# A release has valuable secrets, so end the job as soon as one of these is seen.
kill_on: [runner-memory-access, action-changed]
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
  pages: write
  id-token: write
jobs:
  pages:
    runs-on: ubuntu-24.04
    environment:
      name: github-pages
      url: ${{ steps.deploy.outputs.page_url }}
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: actions/checkout@v7
      - uses: actions/configure-pages@v6
      - uses: actions/upload-pages-artifact@v5
        with:
          path: site
      - uses: actions/deploy-pages@v5
        id: deploy
```
{% endraw %}

The policy:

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

If a step builds the site, add the hosts of that tool, such as those for [Node.js](node.md) or [Ruby](ruby.md).

## Scan with CodeQL

`.github/workflows/codeql.yml`:

```yaml
name: codeql
on:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write
  id-token: write # the server needs to know which job this is
jobs:
  codeql:
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: actions/checkout@v7
      - uses: github/codeql-action/init@v4
        with:
          languages: javascript-typescript
      - uses: github/codeql-action/analyze@v4
```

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
