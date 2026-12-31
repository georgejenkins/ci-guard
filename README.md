# ci-guard

Egress control and runtime monitoring for GitHub Actions.

**Status: milestone 5.** In monitor mode it reports the names each step in a job looks up, what it connects to, and risky actions. In enforce mode it blocks everything that the job's policy doesn't allow, and raises an alert if a job goes on without it. A policy server keeps what each job did, and raises an alert when a workflow goes somewhere new.

As it comes, it only monitors. To enforce, make your own copy of the action and connect it to a [policy server](#policy-server), or use it in [standalone mode](#without-a-policy-server).

On GitHub-hosted runners the rules run inside the VM. Enforce mode therefore takes away every known way to become root, and fails the job if one is left. A kernel exploit would still get past it. For valuable secrets, add [GitHub's own firewall](#githubs-own-firewall), which runs outside the VM.

## Use it

Make it the first step of a job. Its setup then runs before the setup of any later action.

```yaml
steps:
  - uses: georgejenkins/musical-spork@<commit SHA>
  - uses: actions/checkout@v4
  - run: npm ci
```

If your copy of the action is in a private repository, allow your other private repositories to use it under **Settings > Actions > General > Access**.

The job summary then lists, for each step, the programs that connected to something, where they connected, the names they looked up, what was blocked, and any alerts.

In monitor mode, a job gets a warning and carries on if monitoring can't start or stops early. In enforce mode, any failure of the setup or of a health check fails the job.

### What it reports

| | |
| --- | --- |
| Connections | TCP, UDP and ICMP over IPv4 and IPv6, from steps, containers, image pulls and image builds. Each has the hostnames that the same program or step looked up for that address. |
| Names | Every DNS query to port 53, over UDP or TCP, from steps and containers, with the program that sent it. |
| Requests | The host of each connection to port 80 or 443. For traffic that is decrypted or was never encrypted, also the method and path, without the query string. Only with a policy. |
| Policy | Which policy the job was given, what was blocked, and in monitor mode what enforce mode would block. |
| `runner-memory-access` | A process opened the memory of the GitHub runner, which holds the job's secrets. |
| `kernel-module-load`, `ebpf-load` | A step loaded code into the kernel. |
| `process-memory-access` | A process attached to another process, as debuggers do. |
| `credential-access` | A process opened an SSH key, cloud credentials or the runner's own credentials. |
| `raw-socket` | A process opened a raw or packet socket, which can send traffic that isn't listed here. |
| `tampering` | Something stopped ci-guard or tried to, or tried to read its memory. |
| `source-changed` | A file from the repository changed after it was checked out. Only if the policy [asks for it](#changed-source-files). |
| `new-destination` | A step went somewhere that [earlier runs of its workflow](#new-destinations) didn't. Only with a policy server. |

"(blocked)" after an alert means that the attempt failed.

### What it leaves out

- Anything before its setup hook runs: job setup, starting service containers, building container actions, and the setup hooks of actions listed before it.
- Connections to `127.0.0.1`.
- Lookups that a program encrypts, such as DNS over HTTPS. The connection itself is listed.
- In monitor mode on some hosted runners, connections to `api.github.com`. GitHub runs a proxy for it on the VM, and connections inside the VM are left out. The lookup is listed. In enforce mode, these requests go through ci-guard's proxy instead.
- Proof that a connection was for the name shown. Many names can share an address, and a program can connect for a different one.
- Connections that fail before a packet is sent, for example because there is no route.
- Environment variables, request headers, bodies and query strings, which are never collected. Secrets in program arguments are removed before anything is kept. A short secret passed as a plain argument, such as `./deploy.sh hunter2`, can't be recognized. Nor can about half of the random keys with 16 characters and 1 in 450 of those with 20. With 32 characters it is fewer than 1 in 10,000.

### Supported runners

GitHub-hosted `ubuntu-24.04`, `ubuntu-26.04` and `ubuntu-latest` on x64, including jobs that use `container:`. Arm runners, `ubuntu-slim`, Windows and macOS get a warning and run without monitoring.

In a job that uses `container:`, the action can't use `sudo` on the VM. It installs the agent through a helper container that has full access to the VM, made from the job's own image and removed afterwards. This needs the Docker socket, which the runner gives to every job container, and a container that runs as root.

### What it changes in a job in monitor mode

DNS queries go through the agent, which passes each one on to the server that the program chose. Two things differ from an unmonitored job:

- Queries for `HTTPS` and `SVCB` records get an empty answer. Those records can send a client to another address or hide the name it connects to. Clients work without them.
- If a DNS server can't be reached, the program gets a "server failure" answer instead of a network error.

If the gateway stops, even by being killed, the kernel removes the redirect and lookups go straight to their servers again.

If the platform team has a [blocklist](#central-blocklist), connections to ports 80 and 443 also go through the proxy, which refuses the hosts on it. Nothing is decrypted.

## Enforce mode

### What is allowed

- **Names** that the policy lists, those that GitHub's runner needs, and the names that these are an alias for. Other lookups get "no such name".
- **Connections to ports 80 and 443** for those names. The proxy reads the name from the request and resolves it itself, so a program can't pair an allowed name with another address.
- **Requests** that match a method and path, for hosts under `https`. The proxy decrypts these with a certificate that is made for the job. It never decrypts other hosts.
- **GitHub**: reading anything, and writing only to the job's own repository, unless the policy says otherwise. This stops a build from pushing secrets to someone else's repository or gist.

Everything else is refused at once: other ports, connections to IP addresses, QUIC and other UDP, IPv6, ping, and DNS over TLS or HTTPS. Services on `127.0.0.1` still work.

For a host that isn't decrypted, the proxy sees only the name in the TLS handshake. If that host shares its servers with others, as on some CDNs, a program could ask it for one of those instead. List such a host under `https`, so that the proxy also checks the name inside.

### What a step can no longer do

| | |
| --- | --- |
| `sudo` | Doesn't work, unless a central policy sets `privileges: { sudo: true }`. Any step can then switch the rules off, and the summary says so. |
| Writing to `/usr` and `/opt` | Refused, except for tool folders such as `/opt/hostedtoolcache`. `npm install -g` installs into the home folder instead. |
| Running containers | Refused with `docker: build`, the default, and `docker: none`. See [Containers](#containers). |
| `docker build` | Works, with BuildKit as a normal user. Remove `docker/setup-buildx-action` and `docker/setup-qemu-action`. |
| `docker pull`, `push`, `tag`, `load`, `images` | Work. |

Programs with their own certificate list, such as Java's, don't trust the proxy, so they fail for hosts that are limited by method or path. Node.js, Python, curl, git and Docker work.

`RUN` steps in a Dockerfile don't trust it either, so `RUN git clone https://github.com/...` fails. Use `ADD https://github.com/...` instead, or set `build_proxy: true` in a central policy. That prints the URLs that steps request, with their query strings, to the job log.

`methods: [GET]` doesn't include `HEAD`, which `docker pull` and others use.

A registry usually serves an image's layers from other hosts, which the policy has to list too. Docker Hub picks one by where the runner is, and a `# syntax=` line in a Dockerfile needs it as well:

```yaml
dns:
  - registry-1.docker.io
  - auth.docker.io
  - production.cloudfront.docker.com
  - production.cloudflare.docker.com
  - docker-images-prod.s3.dualstack.us-east-1.amazonaws.com
```

The job summary lists the names that were blocked.

### Containers

A central policy with `privileges: { docker: restricted }` lets a job run containers, including `docker compose`, service containers and jobs with `container:`. They get the same names, hosts and paths as steps. They can also reach each other and the VM.

A filter in front of Docker refuses what would give a container more access to the VM:

| | |
| --- | --- |
| Mounts | Only from the job's folders under the home folder, its own folders in `/tmp`, tool folders such as `/opt/hostedtoolcache`, and Docker's socket. Read-only also from `/usr`, and single files that everyone can read. |
| Options | No `--privileged`, `--cap-add`, `--device`, `--gpus`, `--security-opt`, `--cgroup-parent` or `--runtime`, and no `host` value for `--network`, `--pid`, `--ipc`, `--uts` or `--userns`. |
| Networks and volumes | Only bridge networks with private addresses, and volumes without driver options. |
| Everything else | No plugins, swarm or builds by Docker itself. `docker build` uses BuildKit. |

The error message of a refused request names the option. A job whose service containers need more than this fails at the start.

- **`docker: full`** allows every request, so a step can start a container that switches the rules off. The summary says so.
- Containers get the proxy's certificate in `/etc/ci-guard`, and variables such as `SSL_CERT_FILE` that lead to it. A program that ignores those fails for hosts that are limited by method or path.
- Service containers start before the action, so they don't get the certificate, and their traffic is open until the action has started.

### What Tetragon stops

A policy gets these under `tetragon`, besides [`source-integrity`](#changed-source-files). The strict default has both. They act in the kernel, on top of the firewall and the lock-down, and matter most in jobs that may use `sudo`.

| | |
| --- | --- |
| `proxy-only-egress` | A TCP connection to anything but ports 53, 80 and 443 fails with "operation not permitted" before a packet is sent. Services on the VM still work, and so do private addresses if the policy allows containers. |
| `protect-secrets` | Steps can't open the memory of the runner or of ci-guard, read the runner's own credential files, load eBPF programs, kernel modules or another kernel, or send signals to ci-guard. |

- `protect-secrets` raises alerts in monitor mode too. Reading SSH keys or cloud credentials only raises an alert in either mode, because builds have good reasons to do it.
- From a container, loading eBPF programs or kernel modules raises an alert and isn't blocked here. Only `docker: full` lets a container try.
- A step that is root can get around this, for example by asking systemd to stop ci-guard. That is why the network then closes.

### Changed source files

With `source-integrity` under `tetragon`, a `source-changed` alert says which program changed a file that git had checked out, in monitor and in enforce mode. It never blocks, because formatters and code generators have good reasons to change files.

- It covers every work tree that git fills in the job's workspace after ci-guard started, and submodules. Files that git doesn't track don't count, and neither do changes that git makes in the step that checked them out.
- Kernel events name the program. They begin a few seconds after the checkout and cover 10,000 files and folders. Other changes are found by comparing the files with git's index every 30 seconds and at the end. Such an alert has no program.
- A program that changes many files gets 20 alerts, and then one that says "more files".

### Stopping a job

`kill_on` lists alerts that stop the job, such as `kill_on: [runner-memory-access]`. It is empty by default and only works in enforce mode. ci-guard then closes the network, ends every process that the job started, and fails the job. Steps with `if: always()` still run, but without a network.

The alert comes first, so the program can finish what it was doing. What `protect-secrets` blocks stays blocked either way. A repository's own policy can add alerts, but not remove any.

### When something stops

| What stops | Effect |
| --- | --- |
| The gateway | The network stays closed until it is back, which takes less than a second. The job fails at the end. |
| Monitoring, which is the agent or Tetragon | What Tetragon blocks stays blocked. Within 40 seconds the gateway cuts all connections and closes the network, except for what GitHub's runner needs to report the result. The job fails at the end. |
| The firewall's rules | The agent sends a packet to a closed port every few seconds. If it isn't refused, there is a `tampering` alert and the job fails at the end. |
| Setup | Steps lose `sudo`, and the job fails. The network closes in the same way. Without a policy, it is closed from the start. |

The end of the job is checked by a hook that runs as the job's own user. A step that got that far can tamper with the hook, but not with the network rules.

## Policy server

The server gives each job its policy. A job proves which one it is with the identity token that GitHub signs for it. The server checks the token, confirms with GitHub that the job is running, and ties the policy to that job, attempt and agent. Later requests get the same policy, whatever they contain and whatever has changed since.

Without a policy server, the action still monitors and reports.

### Set it up

1. **Create a GitHub App** in your organization with these repository permissions: Contents (read) and Actions (read). Turn its webhook off, unless you want [alerts for jobs that never check in](#alerts-from-the-server). Install it on the repositories that will use ci-guard and on the one that holds the policies. Create a private key.
2. **Create a private repository for central policies** that only your platform team can push to. Put one `.yml` file for each workflow in a folder, such as `policies/`. See [examples/central](examples/central), and check them with `ci-guard validate --central`.
3. **Run the server** behind something that adds HTTPS. GitHub-hosted runners must be able to reach it over the internet.

   ```console
   $ docker build -t ci-guard-server .
   $ docker run -d --name ci-guard -p 127.0.0.1:8080:8080 -v ci-guard:/data -v "$PWD/app.pem:/app.pem:ro" ci-guard-server \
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

A job gets the strict default if no file matches, or if it can't have a token, as in pull requests from forks. That allows only the hosts that GitHub's runner needs. Such jobs stay in monitor mode until the date in `enforce_unlisted_from`, which the platform team sets in `settings.yml` beside the policies. For jobs without a token, put the same file beside `config.json` in your copy of the action.

If the repository has its own `.github/ci-policy.yml`, the server reads it from the default branch, or from the base branch of a pull request, and [merges it](#a-repositorys-own-policy).

### Central blocklist

`blocklist` in `settings.yml` names hosts that no job may reach, whatever its policy or mode. See [examples/central/settings.yml](examples/central/settings.yml).

### Alerts from the server

An agent reports to the server every 10 seconds that it still sees what the job does, and how many alerts of each kind there were. It reports a new kind of alert at once. The reports are signed with a key that only that agent has. The server writes alerts to its log as JSON lines with `"msg":"alert"`. Nothing inside a job can take them back.

| Alert | Meaning |
| --- | --- |
| Those from [the job summary](#what-it-reports) | The agent reported them. |
| `monitoring-stopped` | The agent says that it no longer sees what steps do. |
| `agent-silent` | There was no report for 35 seconds, and GitHub says that the job still runs. |
| `never-checked-in` | A job ran for 5 minutes, or to its end, without asking for its policy. |

For `never-checked-in`, GitHub has to tell the server about jobs. Turn on the App's webhook with the address `https://ci-guard.example.com/v1/github/events`, a secret of at least 16 characters and the event **Workflow job**. Start the server with the same secret in `--webhook-secret-file`. It then expects every job of a repository that a central policy names, so a job that doesn't use the action raises an alert too. Jobs of pull requests from forks don't, because they can't identify themselves.

With `--cancel-runs`, the server also cancels the run of a job in enforce mode that raised one of the last three. The App then needs Actions (read and write). If the run goes on after 30 seconds, the server forces it to stop.

### What the server keeps

The agent sends the entries of its report to the server every 10 seconds, and the rest at the end of the job. The server keeps them for 60 days in `--data`, up to 8 MB for a job. Beyond that it keeps only alerts. Secrets are removed on the runner, as from [the report](#what-it-leaves-out). Nothing goes anywhere else.

`ci-guard events` prints them as JSON lines, with the job and the names of its steps. The server's image has the command too:

```console
$ docker exec ci-guard /ci-guard events --data /data --repository example-org/api --since 24h --alerts
```

To send them to a SIEM, run this on a schedule, or let the SIEM read the files in `/data/events`.

### New destinations

The server remembers where each workflow goes, separately for each branch and for all tags. Once five runs have finished, a destination that none of them used raises a `new-destination` alert, in the job summary and in the server's log.

- Only runs for `push`, `schedule`, `workflow_dispatch` and `release` teach it, because anyone can cause others. A run for a pull request is compared with the branch that it would change.
- A new destination raises an alert in one run. After a run that can teach, it counts as known. One that wasn't used for 60 days is forgotten.
- Names that the policy covers with a wildcard count as one destination. Hosts that GitHub's runner needs never count.

### A policy from earlier runs

`ci-guard suggest` prints a policy that allows what the runs of a workflow used, with the programs and steps in comments:

```console
$ docker exec ci-guard /ci-guard suggest --data /data --repository-id 456789 \
    --workflow-ref example-org/api/.github/workflows/build.yml@refs/heads/main
```

Check every line, since a malicious step in one of those runs would add its hosts too. It lists what enforce mode would block, such as other ports and addresses without a name, in comments below the policy. Without a server, give it reports that jobs saved: `curl -s --unix-socket /run/ci-guard/agent.sock http://agent/report > report.json` in a last step.

### When something is down

Once your copy of the action has a policy server, a job whose policy isn't known fails, because it might be one to enforce.

| What is down | Running jobs | New jobs |
| --- | --- | --- |
| Policy server | Keep their policy. The agent sends its events later. If the server isn't back at the end of the job, the summary says how many are lost. The server has no health reports, so it raises no alerts. | The agent tries for 60 seconds. The job then fails with its network closed. |
| GitHub's API | Keep their policy | The same, unless the server already bound the job. |
| The policy repository | Keep their policy | Use the last good policies, which the server keeps in `--data`. |

The server keeps bindings and events in `--data`, so use a disk that survives a restart. Run one copy of the server, or give all copies the same disk.

## Without a policy server

In standalone mode each repository's own policy applies, capped by a maximum policy that you choose. In your own copy of the action:

1. Set `"standalone": true` in [config.json](config.json).
2. Add `maximum-policy.yml` beside it. See [examples/standalone](examples/standalone), and check it with `ci-guard validate --maximum`.
3. Optionally add `settings.yml` with a blocklist and the date from which repositories without a policy get the strict default.

The agent reads `.github/ci-policy.yml` from the default branch, so a pull request can't change its own rules. The job needs `contents: read`.

## GitHub's own firewall

GitHub has a [firewall outside the VM](https://github.com/github-early-access/actions-native-egress-firewall), in technical preview, for jobs with `runs-on: ubuntu-24.04-firewall`. It holds even if a step becomes root. It reads its rules from the branch that is being run, so a pull request can change them.

1. Generate the rules from the policy, and commit them to the repository:

   ```console
   $ ci-guard firewall --policies policies --repository example-org/api --repository-id 456789 \
       --workflow-ref example-org/api/.github/workflows/build.yml@refs/heads/main \
       --server https://ci-guard.example.com > .github/egress-firewall.yaml
   ```
2. Set `"github_firewall": true` in [config.json](config.json) in your copy of the action. Jobs in enforce mode then fail if those rules are missing, aren't enforced or allow a host that the policy doesn't.

There is one file for each repository, so all of its workflows need the same hosts. The rules have no wildcards. The action can't tell which runner a job uses, so check `runs-on` in review. **This has not been tried on such a runner.**

## Policy files

`ci-guard validate` checks a repository's `.github/ci-policy.yml`, central policies with `--central`, or a maximum policy with `--maximum`. It exits with 0 if every file is valid, 1 if any is invalid and 2 if a file can't be read. See [examples](examples).

```console
$ go run ./cmd/ci-guard validate examples/local/ci-policy.yml
examples/local/ci-policy.yml: valid local policy
```

### A repository's own policy

It can only tighten the central one:

| | |
| --- | --- |
| Hosts, methods and paths | Only what both allow |
| Tetragon policies, `kill_on` | Those of both |
| `mode` | `enforce` if either says so |
| `privileges` | The stricter value |

What it asks for beyond that shows in the job summary as "requested, not applied". A file that isn't valid fails the job.

`ci-guard explain` prints the policy that a job gets, and where each part came from:

```console
$ go run ./cmd/ci-guard explain --policies examples/central --repository example-org/api --repository-id 456789 \
    --workflow-ref example-org/api/.github/workflows/build.yml@refs/heads/main --local examples/local/ci-policy.yml
```

## How it works

1. The action's `pre` hook unpacks the agent, checks its SHA-256 and installs it with the runner's `sudo`.
2. The agent downloads Tetragon v1.8.0, checks its pinned SHA-256 and starts it with the policies in [internal/tetragon/policies](internal/tetragon/policies). Both run as root in a system service, outside the job's processes.
3. The agent gets the job's policy, with the job's identity token from the policy server or with the job's own token from GitHub.
4. It starts the gateway, a service of its own with a DNS server, a proxy and the only access to the firewall. The kernel's firewall redirects all DNS queries and web connections to it, so programs don't need any settings.
5. In enforce mode the agent then removes root access, puts a filter in front of Docker, and checks as the job's user that no known way to become root is left. BuildKit starts when the first image build connects. It runs in its own user and network namespaces, and the gateway is its only way out.
6. The agent matches each event to a step. The runner's diagnostic log gives each step's name and process IDs. A process that detaches from its step keeps it. Containers don't descend from a step, so they are matched to the step that was talking to Docker at the time. Lookups and requests are matched to the program that made them by their source port.
7. Every 10 seconds the agent makes sure that events still arrive, that the gateway answers and that the firewall refuses what it should. It then tells the gateway and the policy server, and sends the server what is new.
8. The `post` hook reads the report from the agent's socket, `/run/ci-guard/agent.sock`, and writes the job summary. The socket is read-only: nothing can change the agent through it, but any process on the VM can read the report.

## Development

| | |
| --- | --- |
| `go test ./...` | Go tests. Some need root: `go test -exec sudo ./internal/agent ./internal/docker ./internal/gateway ./internal/lockdown ./internal/resolver`. |
| `npm ci && npm test` in `action/` | Action tests |
| `scripts/build-dist.sh` | Rebuilds `dist/`, which the action runs. Commit the result; CI checks that it matches the source. |

The `e2e` workflow runs the action on hosted runners. It compares the report with what the job did, tests the policy server with a real identity token, and tries in enforce mode to reach what is blocked, to become root, and as root to stop ci-guard.
