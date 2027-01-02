# Contributing

You need Go 1.27, and Node.js 24 for the action.

| Folder | Content |
| --- | --- |
| `action/` | The action, in TypeScript |
| `cmd/` | The agent, the policy server and the `ci-guard` command |
| `internal/` | Their packages. `internal/tetragon/policies` has the policies for Tetragon. |
| `e2e/` | The tests on hosted runners |
| `examples/` | Complete files to copy: workflows, policies, and a setup for the policy server |
| `docs/` | [The documentation](https://georgejenkins.github.io/ci-guard/) |

[Architecture](docs/architecture/index.md) describes the parts, and says [where the code of each one is](docs/architecture/index.md#where-the-code-is).

## Test

```console
$ go test ./...
$ go test -exec 'podman unshare' ./internal/agent ./internal/docker ./internal/gateway ./internal/lockdown ./internal/resolver
$ cd action && npm ci && npm test
```

The second line runs the tests that need root, as the root user of a user namespace. They then can't change your machine. `-exec sudo` works too.

CI also feeds random data to the parts that read what a build sends. To run one of these tests for longer, for example the one that reads requests:

```console
$ go test ./internal/gateway -run '^$' -fuzz FuzzStream -fuzztime 5m -fuzzminimizetime 1x
```

The others are `FuzzMessages` in `internal/resolver`, `FuzzParse` in `internal/policy`, `FuzzArgs` in `internal/redact` and `FuzzIndex` in `internal/source`.

The `e2e` workflow runs the action on hosted runners. It compares the report with what the job did, and tests the policy server with a real identity token. Its `guard` and `guarded` jobs pass tickets on, with a copy of the server in each. In enforce mode it tries to reach what is blocked, to become root, and as root to stop ci-guard.

It doesn't cover a GitHub App in an organization, a guard job that calls `identify.yml` in another repository, pull requests from forks, and GitHub's own firewall. Try these by hand before a release that changes them.

Some of GitHub's runners have a DNS server and a proxy for `api.github.com` on the VM, and others don't. `e2e/local-dns.sh proxy` sets up the same on a VM that has neither. Without `proxy`, nothing answers at the proxy's address, so a job only works there if ci-guard doesn't lead it to the VM. The script changes the VM's DNS settings, so run it only on a hosted runner.

## Build the action

```console
$ scripts/build-dist.sh
```

This writes `dist/`, which is what the action runs: the compiled TypeScript, the agent and the agent's SHA-256. Don't commit it to this repository. The `e2e` workflow builds it once and tests that build in every job.

## Make a release

GitHub runs an action from the files of a commit, so workflows can only use a release. Once `ci` and `e2e` have passed on `main`, start the `release` workflow there with a new version, such as `v1.2.3`. It does this:

1. It builds `dist/` twice, on two VMs, and stops if the results differ.
2. It makes an [attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations) for the files in `dist/`, which says that this workflow built them.
3. It adds `dist/` to a commit of its own on top of `main`, and tags the commit with the version. No branch has the commit.
4. It publishes a release, which shows the commit ID to use.

ci-guard watches its own builds: each job of the `ci`, `release` and `vulnerabilities` workflows starts with a released version. The `hooks` job in the `e2e` workflow uses one too. Change the commit in all four after each release.

What those jobs can do is in `.github/ci-policy.yml`. It applies to the `e2e` jobs too, which run the hooks of their own commit. ci-guard reads it from `main`, so the `own-policy` job tests a change to it only once that is merged.

## Use an action

Pin every action to the ID of a commit, with its version as a comment, in the workflows, the examples and the docs. A tag can change without you noticing. CI refuses anything else. `git ls-remote --tags https://github.com/actions/checkout` prints the IDs.

## Update dependencies

Dependabot proposes updates of Go modules, npm packages, actions and container images each week, once a release is a week old. Security updates come at once. The rest needs a change by hand:

- Tetragon, in `internal/tetragon/install.go` and `go.mod`, and BuildKit, in `internal/builder/builder.go`. Download the archive and check its SHA-256 first.
- The actions in `docs/` and `examples/`.
- New major versions of `@types/node`, which has to match the Node.js that `action.yml` asks for.
- `govulncheck`, in `.github/workflows/vulnerabilities.yml`, and the theme of the documentation, in `docs/_config.yml`.

The `vulnerabilities` workflow runs `govulncheck` for each push and once a week.

## Change the docs

The pages are Markdown files in `docs/`, and GitHub Pages builds them. CI builds them the same way, checks every link, and validates every policy in them with `ci-guard validate`.

Describe what the latest release does:

- What changed between versions goes into the release notes.
- What ci-guard can't stop goes into [the security model](docs/concepts/security-model.md#what-it-cant-stop). Other pages link there.
- What is tested, planned or missing goes into issues, and not into the docs.
- How the parts work together goes into [Architecture](docs/architecture/index.md). Its diagrams are SVG files in `docs/assets/` that follow the reader's light or dark setting.

In `docs/examples/`, a step that is followed by a table is a test: the `examples` job in the `e2e` workflow runs the step, and checks that the job summary has the rows of that table. If a step needs something from the policy, add it to `e2e/examples/policy.yml` or `settings.yml` too.

ci-guard knows the credential files of common tools and the risky settings from `internal/policy/defaults.yml`. To add one, change that file and the table in `docs/reference/alerts.md`.

In `docs/recipes/`, the `recipes` workflow runs each pair of a workflow and a policy, with the project of the same name in `e2e/recipes/`. It leaves out the guard job, and each job uses its own identity token instead. `node e2e/recipes.mjs list` prints the names. Steps that publish or deploy run with a login that isn't valid, so this tests the hosts and not the result.
