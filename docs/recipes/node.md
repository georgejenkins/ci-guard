---
title: Node.js
parent: Recipes
nav_order: 1
---

# Node.js

Malicious npm packages often use a stolen token to publish more of themselves, or push what they found to a new GitHub repository. These policies block both: the registry can only be read, and [GitHub only takes writes to the job's own repository](../reference/policy-file.md#hosts-that-every-job-can-reach).

## npm

`.github/workflows/build.yml`:

{% raw %}
```yaml
name: build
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
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 22
          cache: npm
      - run: npm ci --no-audit
      - run: npm run build
      - run: npm test
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: enforce
# Steps can install packages, but not publish any.
https:
  - host: registry.npmjs.org
    methods: [GET, HEAD]
privileges: { sudo: false, docker: none }
```

`npm audit` sends a request that this policy refuses, so `--no-audit` leaves it out. To run it, add `POST` to `methods`. Publishing needs `PUT`, so it stays blocked.

## Yarn

Yarn 1 has a hostname of its own for the same registry.

`.github/workflows/build.yml`:

{% raw %}
```yaml
name: build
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
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 22
          cache: yarn
      - run: yarn install --frozen-lockfile
      - run: yarn build
      - run: yarn test
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: enforce
# Steps can install packages, but not publish any.
https:
  - host: registry.yarnpkg.com
    methods: [GET, HEAD]
privileges: { sudo: false, docker: none }
```

## pnpm

`pnpm/action-setup` takes the version from `packageManager` in `package.json`, and downloads it from the same registry.

`.github/workflows/build.yml`:

{% raw %}
```yaml
name: build
on:
  push:
    branches: [main]
permissions:
  contents: read
env:
  npm_config_audit: false # it needs POST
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
      - uses: pnpm/action-setup@73e46992e05b19abd31f2f3c20e0e7370d762115 # v6.1.1
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 22
          cache: pnpm
      - run: pnpm install --frozen-lockfile
      - run: pnpm build
      - run: pnpm test
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: enforce
# Steps can install packages, but not publish any.
https:
  - host: registry.npmjs.org
    methods: [GET, HEAD]
privileges: { sudo: false, docker: none }
```
