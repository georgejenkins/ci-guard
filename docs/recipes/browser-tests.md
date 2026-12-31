---
title: Browser tests
parent: Recipes
nav_order: 9
---

# Browser tests

## Playwright

`.github/workflows/build.yml`:

```yaml
name: build
on:
  push:
    branches: [main]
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
          node-version: 22
          cache: npm
      - run: npm ci --no-audit
      - run: npx playwright install chromium
      - run: npx playwright test
```

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: enforce
dns: [cdn.playwright.dev, playwright.download.prss.microsoft.com]

# Steps can install packages, but not publish any.
https:
  - host: registry.npmjs.org
    methods: [GET, HEAD]
  - host: storage.googleapis.com
    methods: [GET]
    paths: ["/chrome-for-testing-public/*"]
privileges: { sudo: false, docker: none }
```

Playwright gets Chromium from Google's storage, where anyone can have a bucket. So the policy only allows the one with Chrome's builds.

`playwright install --with-deps` needs `sudo`. The runner already has what Chromium needs.

## Cypress

`.github/workflows/build.yml`:

```yaml
name: build
on:
  push:
    branches: [main]
permissions:
  contents: read
  id-token: write # the server needs to know which job this is
env:
  npm_config_audit: false # it needs POST
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: example-org/ci-guard@<commit SHA>
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: cypress-io/github-action@ff1bfba8c015f37c569bbd298653c288a1914cb6 # v7.4.12
        with:
          start: npm start
          wait-on: http://127.0.0.1:3000
```

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: enforce
dns: [download.cypress.io, cdn.cypress.io]

# Steps can install packages, but not publish any.
https:
  - host: registry.npmjs.org
    methods: [GET, HEAD]
privileges: { sudo: false, docker: none }
```

The Electron browser in Cypress looks for updates of its parts at `redirector.gvt1.com`. That stays blocked, and the tests work without it.
