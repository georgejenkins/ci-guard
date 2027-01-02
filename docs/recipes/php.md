---
title: PHP
parent: Recipes
nav_order: 8
---

# PHP

## Build and test

Composer reads the list of packages from Packagist, and gets most packages from GitHub, which every job can read.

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
      - run: composer install --no-interaction
        env:
          COMPOSER_AUTH: '{"github-oauth": {"github.com": "${{ github.token }}"}}'
      - run: vendor/bin/phpunit tests
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: enforce
dns: [repo.packagist.org]
privileges: { sudo: false, docker: none }
```

Composer reports each installation to `packagist.org`, which counts them. That stays blocked, and Composer works without it.

`shivammathur/setup-php` needs `sudo`, so it doesn't work in enforce mode. The runner has PHP and Composer. For another version, use [a job container](../examples/docker.md#use-a-job-container).
