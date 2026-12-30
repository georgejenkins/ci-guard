# ci-guard

Egress control and runtime monitoring for GitHub Actions.

**Status: milestone 2, monitor only.** It reports the names each step in a job looks up, what it connects to, and risky actions. A policy server can give each job a policy, and the report then shows what the policy doesn't list. It blocks nothing yet, and any step that can use `sudo` or Docker can switch it off, so treat it as visibility rather than protection.

## Use it

Make it the first step of a job. Its setup then runs before the setup of any later action.

```yaml
steps:
  - uses: georgejenkins/musical-spork@<commit SHA>
  - uses: actions/checkout@v4
  - run: npm ci
```

While this repository is private, your other private repositories can use the action only if you allow it under **Settings > Actions > General > Access**.

The job summary then lists, for each step, the programs that connected to something, where they connected, the names they looked up, and any alerts. If monitoring can't start, or stops early, the job gets a warning and carries on.

### What it reports

| | |
| --- | --- |
| Connections | TCP, UDP and ICMP over IPv4 and IPv6, from steps, containers, image pulls and image builds. Each has the hostnames that the same program or step looked up for that address. |
| Names | Every DNS query to port 53, over UDP or TCP, from steps and containers, with the program that sent it. |
| Policy | Which policy the job was given, and the names it looked up that the policy doesn't list. Needs a [policy server](#policy-server). |
| `runner-memory-access` | A process opened the memory of the GitHub runner, which holds the job's secrets. |
| `kernel-module-load`, `ebpf-load` | A step loaded code into the kernel. |
| `process-memory-access` | A process attached to another process, as debuggers do. |
| `credential-access` | A process opened an SSH key, cloud credentials or the runner's own credentials. |
| `raw-socket` | A process opened a raw or packet socket, which can send traffic that isn't listed here. |

### What it leaves out

- Anything before its setup hook runs: job setup, starting service containers, building container actions, and the setup hooks of actions listed before it.
- Connections to `127.0.0.1`.
- Lookups that a program encrypts, such as DNS over HTTPS. The connection itself is listed.
- Proof that a connection was for the name shown. Many names can share an address, and a program can connect for a different one.
- Connections that fail before a packet is sent, for example because there is no route.
- Environment variables, request headers, bodies and query strings, which are never collected. Secrets in program arguments are removed before anything is kept. A short secret passed as a plain argument, such as `./deploy.sh hunter2`, can't be recognized.

### Supported runners

GitHub-hosted `ubuntu-24.04`, `ubuntu-26.04` and `ubuntu-latest` on x64, including jobs that use `container:`. Arm runners, `ubuntu-slim`, Windows and macOS get a warning and run without monitoring.

In a job that uses `container:`, the action can't use `sudo` on the VM. It installs the agent through a helper container that has full access to the VM, made from the job's own image and removed afterwards. This needs the Docker socket, which the runner gives to every job container, and a container that runs as root.

### What it changes in a job

DNS queries go through the agent, which passes each one on to the server that the program chose. Two things differ from an unmonitored job:

- Queries for `HTTPS` and `SVCB` records get an empty answer. Those records can send a client to another address or hide the name it connects to. Clients work without them.
- If a DNS server can't be reached, the program gets a "server failure" answer instead of a network error.

If the agent stops, even by being killed, the kernel removes the redirect and lookups go straight to their servers again.

## Policy server

The server gives each job its policy. A job proves which one it is with the identity token that GitHub signs for it. The server checks the token, confirms with GitHub that the job is running, and ties the policy to that job, attempt and agent. Later requests get the same policy, whatever they contain and whatever has changed since.

Without a policy server, the action still monitors and reports.

### Set it up

1. **Create a GitHub App** in your organization with these repository permissions: Contents (read) and Actions (read). Turn its webhook off. Install it on the repositories that will use ci-guard and on the one that holds the policies. Create a private key.
2. **Create a private repository for central policies** that only your platform team can push to. Put one `.yml` file for each workflow in a folder, such as `policies/`. See [examples/central](examples/central), and check them with `ci-guard validate --central`.
3. **Run the server** behind something that adds HTTPS. GitHub-hosted runners must be able to reach it over the internet.

   ```console
   $ docker build -t ci-guard-server .
   $ docker run -d -p 127.0.0.1:8080:8080 -v ci-guard:/data -v "$PWD/app.pem:/app.pem:ro" ci-guard-server \
       --audience https://ci-guard.example.com \
       --owner-id 12345678 \
       --app-id 123456 --app-key-file /app.pem \
       --policy-repo example-org/ci-policies/policies
   ```

   The key file must be readable by user 65532. `--owner-id` is the number that `gh api orgs/example-org --jq .id` prints. Tokens from any other owner are refused.
4. **Put the server's address in your own copy of this action**: set `server` in [config.json](config.json) to the same address as `--audience`. It isn't an action input, because then a workflow could choose its own server.
5. **Let jobs identify themselves**:

   ```yaml
   permissions:
     contents: read
     id-token: write
   ```

   `id-token: write` lets every step in the job request a token for any service. Before you add it, check that your cloud accounts trust only specific workflows, not a whole repository.

### Which policy applies

Every field listed under `match` must match the job's token. If one job could match two files, or any file is invalid, the server refuses the whole set and keeps the last good one. File order never matters.

A job gets the strict default if no file matches, or if it can't have a token, as in pull requests from forks. That allows only the hosts that GitHub's runner needs.

### When something is down

Nothing blocks yet, so a job never fails because of the policy server.

| What is down | Running jobs | New jobs |
| --- | --- | --- |
| Policy server | Keep their policy | The agent tries for 60 seconds. The job then runs with monitoring but no policy, and gets a warning. |
| GitHub's API | Keep their policy | The same, unless the server already bound the job. |
| The policy repository | Keep their policy | Use the last good policies, which the server keeps in `--data`. |

The server keeps bindings in `--data`, so use a disk that survives a restart. Run one copy of the server, or give all copies the same disk.

## Policy files

`ci-guard validate` checks a repository's `.github/ci-policy.yml`, or central policies with `--central`. Central policies are used for reporting only until blocking ships in milestone 3. A repository's own file isn't read yet. See [examples](examples).

```console
$ go run ./cmd/ci-guard validate examples/local/ci-policy.yml
examples/local/ci-policy.yml: valid local policy
```

It exits with 0 if every file is valid, 1 if any is invalid and 2 if a file can't be read.

## How it works

1. The action's `pre` hook unpacks the agent, checks its SHA-256 and installs it with the runner's `sudo`.
2. The agent downloads Tetragon v1.8.0, checks its pinned SHA-256 and starts it with the policies in [internal/tetragon/policies](internal/tetragon/policies). Both run as root in a system service, outside the job's processes.
3. The agent matches each event to a step. The runner's diagnostic log gives each step's name and process IDs. A process that detaches from its step keeps it. Containers don't descend from a step, so they are matched to the step that was talking to Docker at the time.
4. The agent redirects DNS queries to itself with a kernel firewall rule, records them and passes them on. It matches each query to the program that sent it by its source port. Containers on their own network ask Docker's DNS server, so those are matched by the container's address.
5. If a policy server is set, the `pre` hook requests an identity token and hands it to the agent, which exchanges it for the job's policy.
6. The `post` hook reads the report from the agent's socket, `/run/ci-guard/agent.sock`, and writes the job summary. The socket is read-only: nothing can change the agent through it, but any process on the VM can read the report.

## Development

| | |
| --- | --- |
| `go test ./...` | Go tests. The resolver's need root: `go test -exec sudo ./internal/resolver`. |
| `npm ci && npm test` in `action/` | Action tests |
| `scripts/build-dist.sh` | Rebuilds `dist/`, which the action runs. Commit the result; CI checks that it matches the source. |

The `e2e` workflow runs the action on hosted runners and compares its report with what the job did. It also tests the policy server with a real identity token.
