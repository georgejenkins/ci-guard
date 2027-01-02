---
title: Rust
parent: Recipes
nav_order: 5
---

# Rust

## Build and test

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
      - run: cargo build --locked
      - run: cargo test --locked
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: enforce
# Steps can download crates, but not publish any.
https:
  - host: index.crates.io
    methods: [GET, HEAD]
  - host: static.crates.io
    methods: [GET, HEAD]
privileges: { sudo: false, docker: none }
```

The runner has a current Rust. If the repository has a `rust-toolchain.toml`, or the job uses `rustup`, add `static.rust-lang.org` under `dns`.
