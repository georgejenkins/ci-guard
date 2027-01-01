# ci-guard

ci-guard shows what each step of a GitHub Actions job connects to and does. In enforce mode, it blocks everything that the job's policy doesn't allow.

**[Read the documentation](https://georgejenkins.github.io/ci-guard/)**, or the same pages in [docs](docs/index.md).

## Why

A build runs actions, packages and tools that nobody on your team wrote, beside your secrets. ci-guard shows where such code connects, and in enforce mode keeps it from sending them to hosts that you didn't allow. [Why ci-guard](docs/why.md) lists the attacks it protects against, and what it does about real ones such as tj-actions, Trivy and Shai-Hulud.

## Quick start

Make it the first step of a job. Its setup then runs before the setup of any later action.

```yaml
steps:
  - uses: georgejenkins/ci-guard@<commit SHA>
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  - run: npm ci
```

The job summary then lists, for each step, the programs that connected to something, where they connected, the names they looked up, every program that ran, and any alerts. Nothing is blocked yet. [Monitor your first job](docs/get-started.md) has the details.

## Block what isn't allowed

Add `.github/ci-policy.yml` to the repository's default branch. It says what each job can reach and do:

```yaml
version: 1
mode: enforce
https: # for every job that isn't listed below
  - { host: registry.npmjs.org, methods: [GET, HEAD] }
privileges: { sudo: false, docker: none }

jobs:
  ci.yml/test:
    privileges: { docker: restricted }
  release.yml/publish:
    https:
      - { host: uploads.github.com, methods: [POST], paths: ["/repos/example-org/api/releases/*"] }
```

ci-guard reads the file from the default branch before the first step, so neither a step nor a pull request can change the rules of its own run. [Write a repository's policy](docs/guides/repository-policy.md) explains it, and [Move a workflow to enforce mode](docs/guides/enforce.md) says how to get there.

To set rules for many repositories, which they can only tighten, [make your own copy of the action](docs/guides/your-copy.md) and [set up the policy server](docs/guides/policy-server.md). It also keeps a history of what jobs did. [A maximum policy](docs/guides/standalone.md) needs no server.

A policy can also say which programs steps start, switch off parts of the kernel, limit Docker, and end a job on an alert. [Policy file](docs/reference/policy-file.md) explains every field.

To see what a job sends before you block anything, use `mode: monitor` with `tls_visibility: all`. The job summary then has the method, host and path of each request, such as `POST` `api.github.com/gists`. [See what a job requests](docs/examples/network.md#see-what-a-job-requests) has an example.

## Examples

[Recipes](docs/recipes/index.md) has complete workflows and policies for common tools, such as npm, pip, Maven, Docker, Terraform and AWS.

[Examples](docs/examples/index.md) shows each feature with a policy, a step, and what the job summary then says. [examples](examples) has complete files to copy: workflows, policies, and a setup for the policy server.

## Limits

- It runs on GitHub-hosted Ubuntu 24.04 and 26.04 runners with x64 processors. Other runners get a warning and no monitoring.
- On those runners, the rules run inside the VM. Enforce mode takes away every known way to become root, and fails the job if one is left. A kernel exploit would still get past it. See the [security model](docs/concepts/security-model.md).
- A GitHub App in an organization, pull requests from forks, and GitHub's own firewall haven't been tried with the real service yet.

## Security

[SECURITY.md](SECURITY.md) says how to report a vulnerability, and how to check a release.

## Development

[Development](docs/development.md) says how to test and build it.
