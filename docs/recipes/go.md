---
title: Go
parent: Recipes
nav_order: 3
---

# Go

## Build and test

Go's proxy fetches any module that it is asked for, from any host. A step could put a secret in the name of a module on a server of its own. So this policy lists where the modules come from:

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
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version-file: go.mod
      - run: go build ./...
      - run: go test ./...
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
  - host: proxy.golang.org
    methods: [GET]
    paths: ["/github.com/*", "/golang.org/*", "/google.golang.org/*", "/gopkg.in/*"]
privileges: { sudo: false, docker: none }
```

This lists the hosts of all your modules:

```console
$ go list -m all | cut -d/ -f1 | sort -u
```

If `go.sum` is complete, Go doesn't ask its checksum database, `sum.golang.org`. `go mod tidy` keeps it so.

Private modules in the same organization come from `github.com`, with `GOPRIVATE` set. That needs no further host.
