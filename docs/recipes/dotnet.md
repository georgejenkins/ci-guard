---
title: .NET
parent: Recipes
nav_order: 6
---

# .NET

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
env:
  DOTNET_CLI_TELEMETRY_OPTOUT: 1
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
      - uses: actions/setup-dotnet@0f4a354dd5547a28c70b7853dbd95d5b67886e73 # v6.1.0
        with:
          dotnet-version: 10.0.x
      - run: dotnet restore
      - run: dotnet build --no-restore
      - run: dotnet test --no-build
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: enforce
dns:
  - builds.dotnet.microsoft.com
  - ci.dot.net # without it, the setup tries for six minutes
# Steps can install packages, but not publish any.
https:
  - host: api.nuget.org
    methods: [GET, HEAD]
privileges: { sudo: false, docker: none }
```

Two things stay blocked, and the build works without them. The setup asks `aka.ms` where to find a version, and NuGet asks certificate authorities, such as `crl3.digicert.com`, about the signatures of packages.
