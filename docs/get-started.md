---
title: Monitor your first job
nav_order: 3
---

# Monitor your first job

Add one step to a workflow, run it, and read what the job did. Nothing is blocked until your repository has a policy, and you don't need a server.

## 1. Add the action

Put it before every other step. Its setup then runs before the setup of any later action.

```yaml
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: georgejenkins/ci-guard@<commit SHA>
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - run: npm ci
```

Replace `<commit SHA>` with the commit ID that the [latest release](https://github.com/georgejenkins/ci-guard/releases/latest) shows. A tag could change later without you noticing. Other commits don't work, because only a release's own commit has the built programs. [Check a release](https://github.com/georgejenkins/ci-guard/blob/HEAD/SECURITY.md#check-a-release) says how to make sure that they come from ci-guard's source.

## 2. Run the workflow

Push the change, or start the workflow by hand. The log of the step whose name starts with **Pre Run** then says:

```text
Monitoring since 2026-12-31T02:21:49Z with Tetragon v1.8.0. Nothing is blocked, except hosts on the central blocklist.
```

If it says "This job is not monitored", the message gives the reason. See [Troubleshooting](troubleshooting.md).

## 3. Read the job summary

Open the run and scroll to **ci-guard: network activity**. This is part of a summary:

| Step | Program | Destination |
| --- | --- | --- |
| Run npm ci | `node` | `registry.npmjs.org` `203.0.113.10:443` ×48 |
| Run ./build.sh | `curl` | `example.com` `203.0.113.80:443` |

It has a table for each kind of finding:

- **Alerts** are risky actions, such as reading the memory of the GitHub runner, which holds the job's secrets.
- **Connections by step** says which program connected where, and which names it had looked up.
- **Programs by step** lists every program that ran, so a tool that a dependency downloaded stands out.
- **Names looked up without a connection** are worth a look, because a lookup can carry data by itself.

[The job summary](reference/job-summary.md) explains every part, and what it can't show.

## Next

- To block what isn't allowed, add [a policy to your repository](guides/repository-policy.md). Each job can have its own rules.
- To see each request with its method and path, and not only the host, set [`tls_visibility`](examples/network.md#see-what-a-job-requests) in that policy.
- To set rules for many repositories, use a [policy server](guides/policy-server.md) or a [maximum policy](guides/standalone.md).
- To learn what an alert means, see [Alerts](reference/alerts.md).
- To see a policy for the tools that you use, look at the [recipes](recipes/index.md).
- To see what ci-guard can block, look at the [examples](examples/index.md).
