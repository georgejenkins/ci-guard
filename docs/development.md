---
title: Development
nav_order: 7
---

# Development

You need Go 1.27, and Node.js 24 for the action.

| Folder | Content |
| --- | --- |
| `action/` | The action, in TypeScript |
| `cmd/` | The agent, the policy server and the `ci-guard` command |
| `internal/` | Their packages. `internal/tetragon/policies` has the policies for Tetragon. |
| `e2e/` | The tests on hosted runners |
| `examples/` | Policies for each kind of setup |
| `docs/` | This site |

## Test

```console
$ go test ./...
$ go test -exec sudo ./internal/agent ./internal/docker ./internal/gateway ./internal/lockdown ./internal/resolver
$ cd action && npm ci && npm test
```

The second line runs the tests that need root.

The `e2e` workflow runs the action on hosted runners. It compares the report with what the job did, and tests the policy server with a real identity token. In enforce mode it tries to reach what is blocked, to become root, and as root to stop ci-guard.

## Build the action

```console
$ scripts/build-dist.sh
```

This writes `dist/`, which is what the action runs: the compiled TypeScript, the agent and the agent's SHA-256. Don't commit it to this repository. The `e2e` workflow builds it once and tests that build in every job.

## Change these docs

The pages are Markdown files in `docs/`, and GitHub Pages builds them. CI builds them the same way, checks every link, and validates every policy in them with `ci-guard validate`.
