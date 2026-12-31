---
title: Java
parent: Recipes
nav_order: 4
---

# Java

## Maven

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
      - uses: actions/checkout@v7
      - uses: actions/setup-java@v6
        with:
          distribution: temurin
          java-version: 21
          cache: maven
      - run: mvn --batch-mode verify
```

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
      - uses: actions/checkout@v7
      - uses: actions/setup-java@v6
        with:
          distribution: temurin
          java-version: 21
      - uses: gradle/actions/setup-gradle@v6
      - run: ./gradlew build
```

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
