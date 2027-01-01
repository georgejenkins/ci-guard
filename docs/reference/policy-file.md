---
title: Policy file
parent: Reference
nav_order: 1
---

# Policy file

A policy is a YAML file that says what a job can reach and do. The same format is used in three places:

| Kind | Where | Special rules |
| --- | --- | --- |
| Central | The platform team's policy repository, one file for each workflow | Needs `match` |
| Local | [`.github/ci-policy.yml`](../guides/repository-policy.md) in a repository | No `match`, but [`jobs`](#jobs). Can only tighten a central or a maximum policy. |
| Maximum | `maximum-policy.yml` in your copy of the action, for standalone mode | No `match` |

```yaml
version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
  event_name: [push]
mode: enforce
dns: [registry.npmjs.org]
https:
  - host: api.github.com
    methods: [GET]
    paths: ["/repos/example-org/*"]
tetragon: [proxy-only-egress, protect-secrets, hidden-programs, protect-actions]
privileges: { sudo: false, docker: build }
kill_on: [runner-memory-access]
```

A file must be a single YAML document of at most 256 KiB, without aliases. Unknown fields and fields without a value are errors.

## Fields

| Field | Value | If left out |
| --- | --- | --- |
| `version` | `1` | An error |
| `match` | [Which jobs the policy covers](#match) | An error in a central policy |
| `jobs` | [What differs for single jobs](#jobs), only in a local file | All jobs get the same |
| `mode` | `monitor` or `enforce` | `enforce` |
| `dns` | A list of [hostnames](#hostnames) that jobs can look up and connect to on ports 80 and 443. Their traffic isn't decrypted. | No hosts |
| `https` | A list of [hosts to decrypt](#https), with the requests that are allowed | No hosts |
| `tetragon` | A list of [`proxy-only-egress`, `protect-secrets`, `hidden-programs`, `protect-actions` and `source-integrity`](#tetragon) | All except `source-integrity` |
| `programs` | [Which programs steps can start](#programs) | Every program |
| `privileges.sudo` | `true` lets steps use `sudo`. They can then switch the rules off. | `false` |
| `privileges.docker` | `none`, `build`, `restricted` or `full`. See [Build images and run containers](../guides/containers.md). | `build` |
| `privileges.user_namespaces` | `false` stops steps from [creating user namespaces](#parts-of-the-kernel). Chrome's sandbox and rootless containers need them. | `true` |
| `privileges.rare_kernel_features` | `false` stops steps from using [parts of the kernel that builds rarely need](#parts-of-the-kernel). | `true` |
| `build_proxy` | `true` lets `RUN` steps in a Dockerfile reach decrypted hosts. The job log then shows the URLs that they request. | `false` |
| `kill_on` | A list of [alerts](alerts.md) that stop the job, in enforce mode | None |
| `credentials` | [More files with credentials](#credentials) to watch, and programs that can read them without an alert | Only [the built-in list](alerts.md#credential-files) |
| `risky_settings` | [More variables and programs](#risky_settings) that a step shouldn't leave for later ones | Only [the built-in list](alerts.md#risky-settings) |
| `expected_alerts` | [Alerts that are normal](#expected_alerts) for the job | None |
| `tls_visibility` | `true` or `all` [shows encrypted requests in monitor mode](#tls_visibility). | `false` |

With a policy server or in standalone mode, a field that is left out of a local file changes nothing. An empty list, such as `dns: []`, allows nothing.

### `match`

Every field that is present must match the job. All but `job` come from its identity token.

| Field | Matches |
| --- | --- |
| `repository_id` | The repository's numeric ID, in quotes. `gh api repos/OWNER/REPO --jq .id` prints it. Always set it, because a repository's name can be used again after it is renamed or deleted. |
| `workflow_ref` | The workflow file and the ref it runs from, such as `example-org/api/.github/workflows/build.yml@refs/heads/main`. A `*` at the end matches any ending. |
| `job_workflow_ref` | The same for a reusable workflow that the job is in |
| `event_name` | A list of events, such as `[push, schedule]` |
| `job` | A list of jobs by their ID, which is the key under `jobs:` in the workflow file, such as `[build, test]`. Use it with `workflow_ref`. |

- For a pull request, the ref is `refs/pull/<number>/merge`. Use `@refs/pull/*`.
- If a job could match two policies, the server refuses the whole set. The order of files never matters. If one policy for a workflow has `job`, the others for it need `job` too.
- GitHub's identity token doesn't have the job's ID. The agent tells the server, before the job's first step, and the server never changes its answer. This needs ci-guard `v0.4.0` or later in the job and on the server. If the rules depend on the job, the server refuses older agents.

### `jobs`

What differs for single jobs, in a [repository's own policy](../guides/repository-policy.md#give-jobs-their-own-rules):

```yaml
version: 1
mode: enforce
dns: [registry.npmjs.org]
privileges: { sudo: false, docker: none }
jobs:
  ci.yml/test:
    privileges: { docker: restricted }
  ci.yml/*:
    dns: []
  release.yml/publish:
    dns: [upload.example.com]
```

- A name is the workflow's file in `.github/workflows`, a slash, and the job's ID, which is its key under `jobs:` in that file. A matrix has one ID for all of its jobs.
- `ci.yml/*` is for the jobs of `ci.yml` without an entry of their own. Other wildcards aren't allowed. A job gets one entry at most.
- An entry can have all fields except `version`, `match` and `jobs`. It replaces the ones that it names, and lists aren't added to each other. Under `privileges`, `programs` and `risky_settings`, this goes for each field on its own: `ci.yml/test` can't use `sudo` either.
- For a job in a reusable workflow, the file is the one that calls it, and the ID is the one in the reusable workflow. If `ci.yml` calls a workflow with the job `scan`, the name is `ci.yml/scan`.
- For workflows from another repository, such as those that an organization requires, only the top of the file applies.
- With a policy server or in standalone mode, the job's rules are put together first, and are [merged](#how-a-repositorys-policy-is-merged) then.

### `https`

| Field | Value | If left out |
| --- | --- | --- |
| `host` | A [hostname](#hostnames) | An error |
| `methods` | A list of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` and `TRACE`. `GET` doesn't include `HEAD`, which `docker pull` and others use. | Any method |
| `paths` | A list of [paths](#paths) | Any path |

A host under `https` doesn't have to be under `dns` too. If several entries cover a host, the narrowest one under `https` applies, even if `dns` also lists the host.

### `tls_visibility`

Almost every connection is encrypted, so without this field a report in monitor mode has only the host of each. With it, ci-guard decrypts the traffic to some hosts and lists the method, host and path of each request. The summary also shows which of them enforce mode would block.

| Value | In monitor mode, ci-guard decrypts |
| --- | --- |
| `false` | Nothing |
| `true` | Hosts under `https`, `github.com` and `api.github.com`, which are the ones that enforce mode decrypts |
| `all` | Every host, except those under `dns` and those that [GitHub's runner needs](#hosts-that-every-job-can-reach) |

This reads everything but the traffic to one host, where a program has its own list of certificates:

```yaml
version: 1
mode: monitor
tls_visibility: all
dns: [repo.example.com]
https:
  - { host: registry.npmjs.org, methods: [GET, HEAD] }
```

[See what a job requests](../examples/network.md#see-what-a-job-requests) shows what the summary then has.

It changes nothing in enforce mode, and blocks nothing in monitor mode. Query strings, headers and bodies are never recorded. The certificates are made for this job only, and their key never leaves the gateway. This needs ci-guard `v0.5.0` or later. Older releases ignore the field in a central policy, and don't accept it in a repository's own file.

These connections work as usual, but stay encrypted. The summary lists them with the reason:

- **A Java that the job downloads**, because it has its own list of certificates. The runner's own versions are read. You can [point another one to the system's list](enforce-mode.md#java), and then it is read too.
- **Containers that a step starts, image builds and Docker itself.** Steps in a job with `container:` are covered.
- **Servers with a certificate that the VM doesn't trust**, such as a company's internal one, and servers that ask for the program's own certificate.
- **Programs that rejected ci-guard's certificate before.** Nobody can know this in advance, so a program's first such connection fails. ci-guard then leaves the later ones alone. A program that accepted the certificate for some hosts can fail once for each host where it doesn't. If that breaks a step, put the host under `dns`.

[Troubleshooting](../troubleshooting.md#a-connection-stayed-encrypted) has every reason, and what to do. Traffic over HTTP/3 doesn't go through the proxy and isn't read either.

A repository's own file can turn this on where the platform team hasn't, but can't turn it off.

Up to `v0.5.1`, two things are different:

- On some hosted runners, requests to `api.github.com` are missing. GitHub has a DNS server and a proxy for that host on the VM, and connections inside the VM are left out. Newer versions give programs the host's real address instead.
- A program that opens several connections at once, and closes those that it doesn't need, can be taken for one that rejects the certificate. Its later connections to that host then stay encrypted.

### `tetragon`

These act in the kernel, on top of the firewall and the removal of `sudo`.

| Policy | Effect |
| --- | --- |
| `proxy-only-egress` | In enforce mode, a TCP connection to anything but ports 53, 80 and 443 fails before a packet is sent. Services on the VM still work, and so do private addresses if the policy allows containers. |
| `protect-secrets` | In enforce mode, steps can't open the memory of the runner or of ci-guard, read the runner's own credential files, load eBPF programs, kernel modules or another kernel, or send signals to ci-guard. |
| `hidden-programs` | In enforce mode, steps can't start a program [from memory or from a deleted file](alerts.md#hidden-programs). |
| `protect-actions` | In enforce mode, only the runner can change the actions that it downloaded before the first step, its own programs and its log. Every step could otherwise change what a later step runs. |
| `source-integrity` | Raises [`source-changed`](alerts.md#changed-source-files) when a file changes after its checkout. It never blocks. |

The alerts for what `protect-secrets`, `hidden-programs` and `protect-actions` cover are raised whether or not the policy lists them.

`protect-actions` lets steps add files next to an action's own, and use `chmod +x` on them. An action that rewrites its own files while it runs fails in enforce mode. If you can't replace such an action, leave `protect-actions` out of the policy.

### `programs`

A policy can say which programs steps start. In enforce mode, others fail with "Operation not permitted". In monitor mode there is only [an alert](alerts.md#programs-outside-the-policy).

```yaml
programs:
  allow: [/usr/bin/git, "/usr/lib/git-core/*", "/opt/hostedtoolcache/node/*"]
  deny: ["/usr/bin/python3*"]
privileges: { user_namespaces: false }
```

| Field | Value | If left out |
| --- | --- | --- |
| `allow` | The programs that can run | Every program |
| `deny` | Programs that can't run even if `allow` covers them | None |

- Write whole paths. A `*` can only be the last character, and also covers folders below. `~/` is `/home/runner/`.
- A program is known by its real path. If an entry is a link when the job begins, what it leads to is covered too. A link that a step makes later changes nothing.
- A script needs both itself and its interpreter in the list, unless a step hands it to the interpreter, as in `bash script.sh`.
- The runner's own programs, which include the Node.js that runs actions, and ci-guard can always run.
- Programs in containers and in image builds aren't covered.
- This and the [settings for the kernel](#parts-of-the-kernel) need ci-guard `v0.2.0` or later. The policy server refuses older ones for such a policy.

`ci-guard suggest --programs` writes a list [from earlier runs](../guides/enforce.md#limit-the-programs-too). [The examples](../examples/programs.md) show lists, and what happens to a program that isn't in one.

What a list can't do:

- **Interpreters run any script.** If `bash`, `python3` or `node` can run, so can everything that is written for it.
- **Folders that steps can write to** can get any program. `validate` warns about these, such as `~/`, `/tmp` and `/opt/hostedtoolcache`.
- **In a user namespace, a step can put its own program at an allowed path**, such as `/usr/bin/git`. Set `user_namespaces: false` too.
- **The dynamic loader** runs any file that it is given. If `allow` covers it, as `/usr/*` does, there is an alert, but the file runs. You can deny `/lib64/ld-linux-x86-64.so.2`. `ldd` then fails too, and other programs aren't affected.

So a list stops tools that a build never needs, and most malware that brings its own program. A careful attacker can use what the build itself uses.

### Parts of the kernel

Holes in the kernel are a way to become root, and many were in parts that builds rarely use. A policy can switch these off for steps:

| Setting | With `false`, these fail |
| --- | --- |
| `user_namespaces` | Creating a user namespace. Chrome needs `--no-sandbox` then. `bwrap`, `unshare -U` and rootless Podman don't work. |
| `rare_kernel_features` | `io_uring`, and sockets other than Unix, IPv4, IPv6, netlink and packet ones, such as `AF_ALG` and `AF_VSOCK` |

GitHub's `ubuntu-24.04` image already limits user namespaces through AppArmor: `unshare -Ur` fails there without ci-guard too. There are known ways around that limit, so set `user_namespaces: false` if your build doesn't need them.

`docker build` isn't affected, because BuildKit doesn't run as part of a step. In containers, [Docker's default profile](https://docs.docker.com/engine/security/seccomp/) already refuses user namespaces and, in current versions, `io_uring`.

### `credentials`

ci-guard knows [the credential files of common tools](alerts.md#credential-files), and raises `credential-access` when another program reads one. Add your own files here, or more programs to a file that it knows:

```yaml
credentials:
  - file: ~/.config/acme/token   # another file
    programs: [acme]
  - file: ~/.kube/config         # a file in the built-in list
    programs: [k9s]
```

| Field | Value | If left out |
| --- | --- | --- |
| `file` | A whole path. `~/` stands for any user's home folder, and `*/` for any folder, such as `*/.config/acme/token`. No other wildcards. | An error |
| `programs` | [Programs](#program-patterns) that can read the file without an alert | None, if no other entry has the file |

If several entries have a file, the programs of all of them count. This never blocks a program, and can't take a file or a program off the built-in list. A policy can have up to 100 entries.

### `risky_settings`

A step can set variables for later steps through `GITHUB_ENV`, and add folders to `PATH`. ci-guard raises `risky-setting` for [those that change what later steps run or trust](alerts.md#risky-settings). Add your own here:

```yaml
risky_settings:
  variables:
    - name: PIP_INDEX_URL            # any value
    - name: ACME_OPTIONS             # only with such an option
      words: ["--plugin*"]
    - name: LD_LIBRARY_PATH          # in the built-in list, with one more folder that is fine
      safe_paths: [/srv/acme/lib]
  programs: [kubectl, terraform]     # a folder in PATH shouldn't bring these
```

| Field of `variables` | Value |
| --- | --- |
| `name` | The variable. Capital letters matter, so list `npm_config_registry` and `NPM_CONFIG_REGISTRY` if a tool reads both. A `*` at the end stands for any text, as in `ACME_*`. The alert shows the name as it is here, and never the value. |
| `words` | Patterns. The variable counts only if a word of its value is like one of them. A `*` stands for any text. |
| `safe_paths` | Files and folders. The variable counts only if a path in its value is neither one of them nor below one. `~/` stands for any user's home folder. |

With neither `words` nor `safe_paths`, every value counts except an empty one. `programs` are names without a folder. Each list can have up to 100 entries.

If several entries have a variable, any of their `words` counts, and the `safe_paths` of all of them are fine. This never blocks a step, and can't take anything off the built-in list. If your builds have a good reason for one of its variables, such as `GIT_SSH_COMMAND`, [expect the alert](#expected_alerts).

### `expected_alerts`

An alert that is normal for a job [moves to a list of its own](alerts.md#expected-alerts) and doesn't stop the job:

```yaml
expected_alerts:
  - alert: risky-setting
    detail: "* sets GIT_SSH_COMMAND"
    reason: The deploy key needs its own command.
```

| Field | Value |
| --- | --- |
| `alert` | The [name of the alert](alerts.md#from-a-job). Those marked **high** and `action-changed` can't be expected. |
| `program` | [The program](#program-patterns) that raises it, which is the last one that the job summary shows for the alert |
| `detail` | What the job summary shows as its detail. A `*` stands for any text. |
| `reason` | Why it is normal. The job summary shows it. |

`alert` and `reason` are always needed, and `program`, `detail` or both. For `new-destination` and `new-program`, use only `detail`, which is the host or the program that is new.

{: .warning }
> Make an entry as narrow as you can. A malicious step that does the same thing is expected too.

### Program patterns

These are for `credentials` and `expected_alerts`. [`programs`](#programs) has its own rules.

| Pattern | Covers |
| --- | --- |
| `acme` | A program with this name, in any folder |
| `acme*` | Every program whose name begins like this |
| `/opt/acme/bin/acme` | This path only |
| `/opt/acme/*`, `~/tools/*`, `*/acme/bin/*` | Every program below such a folder |

A program can have any name, and a step can put one at most paths. So these lists are good against mistakes and careless thieves, not careful ones.

{: .note }
> `credentials` and `expected_alerts` need ci-guard `v0.2.0` or later, and `risky_settings` needs `v0.3.0` or later. The action of an older one ignores them, and its policy server refuses the file.

## Hostnames

- Write a full name in lower case, without a scheme, port or path. IP addresses aren't allowed.
- A wildcard can only be the first label. `*.example.com` covers `a.example.com` and `a.b.example.com`, but not `example.com`.
- `ci-guard validate` warns about wildcards for domains where anyone can create a name, such as `*.amazonaws.com`, `*.fly.dev` or `*.co.uk`. It knows those in the [public suffix list](https://publicsuffix.org/) and some more:

```console
$ ci-guard validate .github/ci-policy.yml
.github/ci-policy.yml:3:7: warning: *.amazonaws.com: anyone can create names under amazonaws.com, so a build could send data to an attacker
.github/ci-policy.yml:3:26: warning: *.fly.dev: anyone can create names under fly.dev, so a build could send data to an attacker
.github/ci-policy.yml:3:39: warning: *.co.uk: anyone can create names under co.uk, so a build could send data to an attacker
.github/ci-policy.yml: valid local policy
```

Write the full names that the job needs instead, such as `example-org-artifacts.s3.eu-west-1.amazonaws.com`.

## Paths

- A path starts with `/` and has no query string. Write it decoded, without `%` escapes.
- A wildcard can only be the last character. `/repos/example-org/*` covers everything below it.
- The path of a request is decoded once and then compared. A request is refused if a server could read its path in another way, for example with `..` or double encoding.

## Hosts that every job can reach

GitHub's runner needs these, so a policy can't remove them:

- `codeload.github.com`
- `*.actions.githubusercontent.com`
- `objects.githubusercontent.com`, `objects-origin.githubusercontent.com`
- `github-releases.githubusercontent.com`, `github-registry-files.githubusercontent.com`, `release-assets.githubusercontent.com`
- The storage accounts that GitHub publishes for logs, artifacts and caches
- `hosted-compute-*.githubapp.com` and `glb-*-public-internal.githubapp.com`, which GitHub's own services on hosted runners report to. GitHub doesn't document these. They were seen on its runners.

`github.com` and `api.github.com` are always there too, with limits. A job can read anything, which includes `git fetch`, but write only to its own repository. This stops a build from pushing secrets to another repository or a gist. To change the limits, list the host under `https`, and that entry replaces them. Listing it under `dns` doesn't lift them.

{: .warning }
> `POST /graphql` on `api.github.com` reaches every repository that the token can. No path rule limits it.

## The VM's clock (`chronyd`)

Ubuntu keeps its clock right with a service named `chronyd`, which asks time servers on UDP port 123. Enforce mode closes that port for every program, and no policy can open it. So on some GitHub-hosted runners, the job summary has rows like these under **Blocked**:

| Step | Program | Destination | Reason |
| --- | --- | --- | --- |
| VM service | `chronyd` | `185.125.190.56:123` UDP | Only DNS and ports 80 and 443 are open. |
| VM service | `chronyd` | `169.254.169.123:123` UDP (internal) | The VM's own network is closed. |

- **They are harmless.** They don't come from your job, raise no alert and don't fail it. The clock runs on, but isn't corrected during the job.
- **There is nothing to add to the policy.** A time server under `dns` can be looked up, but port 123 stays closed.
- **They don't show in every run.** They were seen on runners in Amazon's cloud, and not on those in Azure. GitHub chooses where a job runs.

If a row with port 123 names a step instead of **VM service**, your job sent it. Check it like any other blocked connection.

## The strict default

It applies to a job that no central policy matches, to one that can't identify itself to the policy server, and in standalone mode to a repository without a policy.

- It allows only the hosts that every job can reach.
- `sudo` is off, and Docker can only build.
- `proxy-only-egress`, `protect-secrets`, `hidden-programs` and `protect-actions` are on.

It stays in monitor mode until the date in `enforce_unlisted_from`.

## Settings for every job

`settings.yml` sits beside the central policies, and beside `config.json` in your copy of the action.

```yaml
version: 1
blocklist: ["*.ngrok.io", "*.ngrok-free.app", webhook.site]
enforce_unlisted_from: 2027-06-01
```

| Field | Value | If left out |
| --- | --- | --- |
| `version` | `1` | An error |
| `blocklist` | [Hostnames](#hostnames) that no job can reach, whatever its policy says, in monitor mode too. Hosts that the runner needs aren't allowed here. | Nothing is blocked |
| `enforce_unlisted_from` | The date from which the strict default is enforced | It never is |
| `credentials` | As [in a policy](#credentials), for every job | Only the built-in list |
| `risky_settings` | As [in a policy](#risky_settings), for every job | Only the built-in list |
| `expected_alerts` | As [in a policy](#expected_alerts), for every job | None |

So what your tools have in common needs to be written only once. An entry in a policy is added to these.

The server uses the file beside the policies. The copy in the action is for jobs that can't identify themselves, and for all jobs with a policy if there is no server.

## How a repository's policy is merged

With a policy server or in standalone mode, a repository can only tighten the central or the maximum policy:

| Field | Result |
| --- | --- |
| `dns`, `https` | Only the hosts, methods and paths that both allow, wildcards included |
| `tetragon`, `kill_on` | Everything that either lists |
| `mode` | `enforce` if either says so |
| `tls_visibility` | The one that shows more: `all`, then `true`, then `false` |
| `programs` | Only programs that both allow and neither denies |
| `privileges` | The stricter value of each |
| `build_proxy` | On only if the central policy turns it on and the local one doesn't turn it off |
| `credentials` | The files of both. The programs in a local file only count for files that neither the central policy, the settings nor the built-in list has. |
| `risky_settings` | Everything that either lists. A local file can't add `safe_paths` for a variable that is listed already. |
| `expected_alerts` | Only those of the central policy and the settings |

What isn't used shows in the job summary under **Requested in this repository's own policy, but not applied**.

`ci-guard explain` prints the result with the source of each part.
