---
title: .NET
parent: Recipes
nav_order: 6
---

# .NET

## Build and test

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
      - uses: actions/setup-dotnet@v4
        with:
          dotnet-version: 8.0.x
      - run: dotnet restore
      - run: dotnet build --no-restore
      - run: dotnet test --no-build
```

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: enforce
dns: [api.nuget.org, builds.dotnet.microsoft.com]
privileges: { sudo: false, docker: none }
```
