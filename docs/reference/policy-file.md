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
| Local | `.github/ci-policy.yml` in a repository | No `match`; can only tighten |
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
| `mode` | `monitor` or `enforce` | `enforce` |
| `dns` | A list of [hostnames](#hostnames) that jobs can look up and connect to on ports 80 and 443. Their traffic isn't decrypted. | No hosts |
| `https` | A list of [hosts to decrypt](#https), with the requests that are allowed | No hosts |
| `tetragon` | A list of [`proxy-only-egress`, `protect-secrets`, `hidden-programs`, `protect-actions` and `source-integrity`](#tetragon) | All except `source-integrity` |
| `privileges.sudo` | `true` lets steps use `sudo`. They can then switch the rules off. | `false` |
| `privileges.docker` | `none`, `build`, `restricted` or `full`. See [Build images and run containers](../guides/containers.md). | `build` |
| `build_proxy` | `true` lets `RUN` steps in a Dockerfile reach decrypted hosts. The job log then shows the URLs that they request. A local file can only turn it off. | `false` |
| `kill_on` | A list of [alerts](alerts.md) that stop the job, in enforce mode | None |
| `tls_visibility` | Reserved. It has no effect yet and is only accepted in a central policy. | `false` |

In a local file, a field that is left out changes nothing. An empty list, such as `dns: []`, allows nothing.

### `match`

Every field that is present must match the job's identity token.

| Field | Matches |
| --- | --- |
| `repository_id` | The repository's numeric ID, in quotes. `gh api repos/OWNER/REPO --jq .id` prints it. Always set it, because a repository's name can be used again after it is renamed or deleted. |
| `workflow_ref` | The workflow file and the ref it runs from, such as `example-org/api/.github/workflows/build.yml@refs/heads/main`. A `*` at the end matches any ending. |
| `job_workflow_ref` | The same for a reusable workflow that the job is in |
| `event_name` | A list of events, such as `[push, schedule]` |

- For a pull request, the ref is `refs/pull/<number>/merge`. Use `@refs/pull/*`.
- If a job could match two policies, the server refuses the whole set. The order of files never matters.

### `https`

| Field | Value | If left out |
| --- | --- | --- |
| `host` | A [hostname](#hostnames) | An error |
| `methods` | A list of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` and `TRACE`. `GET` doesn't include `HEAD`, which `docker pull` and others use. | Any method |
| `paths` | A list of [paths](#paths) | Any path |

A host under `https` doesn't have to be under `dns` too. If several entries cover a host, the narrowest one under `https` applies, even if `dns` also lists the host.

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

## Hostnames

- Write a full name in lower case, without a scheme, port or path. IP addresses aren't allowed.
- A wildcard can only be the first label. `*.example.com` covers `a.example.com` and `a.b.example.com`, but not `example.com`.
- `ci-guard validate` warns about wildcards for domains where anyone can create a name, such as `*.amazonaws.com`.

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

## The strict default

It applies to a job that no central policy matches, to one that can't identify itself, and in standalone mode to a repository without a policy.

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

The server uses the file beside the policies. The copy in the action is for jobs that can't identify themselves, and for standalone mode.

## How a repository's policy is merged

| Field | Result |
| --- | --- |
| `dns`, `https` | Only the hosts, methods and paths that both allow, wildcards included |
| `tetragon`, `kill_on` | Everything that either lists |
| `mode` | `enforce` if either says so |
| `privileges` | The stricter value of each |
| `build_proxy` | On only if the central policy turns it on and the local one doesn't turn it off |

`ci-guard explain` prints the result with the source of each part.
