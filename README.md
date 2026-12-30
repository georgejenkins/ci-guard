# ci-guard

Egress control and runtime monitoring for GitHub Actions.

**Status: milestone 1, monitor only.** It reports what each step in a job connects to and flags risky actions. It blocks nothing yet, and any step that can use `sudo` or Docker can switch it off, so treat it as visibility rather than protection.

## Use it

Make it the first step of a job. Its setup then runs before the setup of any later action.

```yaml
steps:
  - uses: georgejenkins/musical-spork@<commit SHA>
  - uses: actions/checkout@v4
  - run: npm ci
```

While this repository is private, your other private repositories can use the action only if you allow it under **Settings > Actions > General > Access**.

The job summary then lists, for each step, the programs that connected to something, where they connected, and any alerts. If monitoring can't start, or stops early, the job gets a warning and carries on.

### What it reports

| | |
| --- | --- |
| Connections | TCP, UDP and ICMP over IPv4 and IPv6, from steps, containers, image pulls and image builds. Addresses only; hostnames come with DNS logging in milestone 2. |
| `runner-memory-access` | A process opened the memory of the GitHub runner, which holds the job's secrets. |
| `kernel-module-load`, `ebpf-load` | A step loaded code into the kernel. |
| `process-memory-access` | A process attached to another process, as debuggers do. |
| `credential-access` | A process opened an SSH key, cloud credentials or the runner's own credentials. |
| `raw-socket` | A process opened a raw or packet socket, which can send traffic that isn't listed here. |

### What it leaves out

- Anything before its setup hook runs: job setup, starting service containers, building container actions, and the setup hooks of actions listed before it.
- Connections to `127.0.0.1`.
- Connections that fail before a packet is sent, for example because there is no route.
- Environment variables, request headers, bodies and query strings, which are never collected. Secrets in program arguments are removed before anything is kept. A short secret passed as a plain argument, such as `./deploy.sh hunter2`, can't be recognized.

### Supported runners

GitHub-hosted `ubuntu-24.04`, `ubuntu-26.04` and `ubuntu-latest` on x64, including jobs that use `container:`. Arm runners, `ubuntu-slim`, Windows and macOS get a warning and run without monitoring.

In a job that uses `container:`, the action can't use `sudo` on the VM. It installs the agent through a helper container that has full access to the VM, made from the job's own image and removed afterwards. This needs the Docker socket, which the runner gives to every job container, and a container that runs as root.

## Policy files

`ci-guard validate` checks a repository's `.github/ci-policy.yml`, or central policies with `--central`. Policies aren't applied yet. See [examples](examples).

```console
$ go run ./cmd/ci-guard validate examples/local/ci-policy.yml
examples/local/ci-policy.yml: valid local policy
```

It exits with 0 if every file is valid, 1 if any is invalid and 2 if a file can't be read.

## How it works

1. The action's `pre` hook unpacks the agent, checks its SHA-256 and installs it with the runner's `sudo`.
2. The agent downloads Tetragon v1.8.0, checks its pinned SHA-256 and starts it with the policies in [internal/tetragon/policies](internal/tetragon/policies). Both run as root in a system service, outside the job's processes.
3. The agent matches each event to a step. The runner's diagnostic log gives each step's name and process IDs. A process that detaches from its step keeps it. Containers don't descend from a step, so they are matched to the step that was talking to Docker at the time.
4. The `post` hook reads the report from the agent's socket, `/run/ci-guard/agent.sock`, and writes the job summary. The socket is read-only: nothing can change the agent through it, but any process on the VM can read the report.

## Development

| | |
| --- | --- |
| `go test ./...` | Go tests |
| `npm ci && npm test` in `action/` | Action tests |
| `scripts/build-dist.sh` | Rebuilds `dist/`, which the action runs. Commit the result; CI checks that it matches the source. |

The `e2e` workflow runs the action on hosted runners and compares its report with what the job did.
