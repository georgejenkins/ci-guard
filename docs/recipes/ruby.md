---
title: Ruby
parent: Recipes
nav_order: 7
---

# Ruby

## Build and test

Uploads go to the same host as downloads, so this policy only allows reading:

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
      - uses: ruby/setup-ruby@34b365e1e32b15356c6b9ac5c747c8bcfc9ffd5b # v1.353.0
        with:
          bundler-cache: true # runs bundle install
      - run: bundle exec rake test
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: enforce
https:
  - host: rubygems.org
    methods: [GET, HEAD]
  - host: index.rubygems.org
    methods: [GET, HEAD]
privileges: { sudo: false, docker: none }
```
