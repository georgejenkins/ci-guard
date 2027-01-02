---
title: Java
parent: Recipes
nav_order: 4
---

# Java

The runner has Temurin 8, 11, 17, 21 and 25. For another version, add `api.adoptium.net`. The download itself comes from GitHub.

To limit a registry by method or path, list it under [`https`](../reference/policy-file.md#https) instead of `dns`. That works with the versions above, and for others [with a variable](../reference/enforce-mode.md#java).

## Maven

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
      - uses: actions/setup-java@d1374f8ac74474200d16ef8ecee22c7ae7a51880 # v6.3.0
        with:
          distribution: temurin
          java-version: 21
          cache: maven
      - run: mvn --batch-mode verify
```
{% endraw %}

The policy:

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
mode: enforce
dns: [repo.maven.apache.org]
privileges: { sudo: false, docker: none }
```

## Gradle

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
      - uses: actions/setup-java@d1374f8ac74474200d16ef8ecee22c7ae7a51880 # v6.3.0
        with:
          distribution: temurin
          java-version: 21
      - uses: gradle/actions/setup-gradle@e8fca55a592a1b6a1217db26eec54c8faaf5aceb # v6.5.0
      - run: ./gradlew build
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
  - services.gradle.org
  - downloads.gradle.org # checksums of wrappers that the action doesn't know
  - plugins.gradle.org
  - plugins-artifacts.gradle.org
  - repo.maven.apache.org
privileges: { sudo: false, docker: none }
```
