---
title: Go
parent: Recipes
nav_order: 3
---

# Go

## Build and test

Go's proxy and checksum database fetch any module that they are asked for, from any host. A step could put a secret in the name of a module on a server of its own. So this policy lists where the modules come from:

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
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - run: go build ./...
      - run: go test ./...
```

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: enforce
https:
  - host: proxy.golang.org
    methods: [GET]
    paths: ["/github.com/*", "/golang.org/*", "/google.golang.org/*", "/gopkg.in/*"]
  - host: sum.golang.org
    methods: [GET]
    paths: ["/tile/*", "/lookup/github.com/*", "/lookup/golang.org/*", "/lookup/google.golang.org/*", "/lookup/gopkg.in/*"]
privileges: { sudo: false, docker: none }
```

This lists the hosts of all your modules:

```console
$ go list -m all | cut -d/ -f1 | sort -u
```

Private modules in the same organization come from `github.com`, with `GOPRIVATE` set. That needs no further host.
