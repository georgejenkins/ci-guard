---
title: Enforce mode
parent: Reference
nav_order: 4
---

# Enforce mode

What a job can and can't do while its policy is in enforce mode.

## Network

| Traffic | Result |
| --- | --- |
| DNS queries for names that the policy lists, those that the runner needs, and what these are an alias for | Answered |
| DNS queries for other names | "No such name" |
| DNS queries to GitHub's own DNS server on the VM, which some hosted runners have | Answered by a server outside the VM, under the same rules. So programs get the real address of `api.github.com`, and not that of GitHub's proxy. |
| Connections to ports 80 and 443 for allowed names | Allowed. The proxy reads the name from the request and resolves it itself, so an allowed name can't be paired with another address. |
| Requests to hosts under `https` | Allowed if the method and path match. The proxy decrypts them with a certificate made for this job. |
| Requests that aren't allowed | Status 403 with the header `X-Ci-Guard: blocked`, or a failed TLS handshake for hosts that aren't decrypted |
| Other ports, IP addresses without a name, QUIC and other UDP, IPv6, ping, DNS over TLS or HTTPS | Refused at once |
| Services on `127.0.0.1` | Not affected |

For a host under `dns`, the proxy sees only the name in the TLS handshake. If the host shares its servers with others, as on some CDNs, a program could ask it for one of those instead. List such a host under `https`, so that the proxy also checks the name inside.

## Root access

| | |
| --- | --- |
| `sudo` | Doesn't work, unless the policy sets `privileges: { sudo: true }` |
| Writing to `/usr` and `/opt` | Refused, except for tool folders such as `/opt/hostedtoolcache` |
| `npm install -g` | Works, and installs into the home folder |
| `docker build` | Works, with BuildKit as a normal user |
| `docker pull`, `push`, `tag`, `load`, `images` | Work |
| `docker run`, `compose`, `exec` | Refused with `docker: none` and `docker: build` |

After ci-guard has removed root access, it checks as the job's user that no known way to become root is left. If it finds one, the job fails.

## Programs

| | |
| --- | --- |
| Programs from the VM, the repository, a package manager or a compiler | Run, and are [recorded](job-summary.md#programs) |
| Programs from memory, whose file was deleted, or whose path is longer than about 4,000 characters | Fail to start with "Operation not permitted", if the policy has `hidden-programs` |
| Programs that [`programs`](policy-file.md#programs) in the policy doesn't allow | Fail to start with "Operation not permitted" |
| User namespaces, `io_uring` and rare kinds of sockets | Work, unless the policy [switches them off](policy-file.md#parts-of-the-kernel) |

## Files of the runner

| | |
| --- | --- |
| Changing an action that the runner downloaded, one of its programs or its log | Refused with "Operation not permitted", if the policy has `protect-actions` |
| Adding files beside those of an action | Works |
| Reading the memory of the runner, or its own credential files | Refused, if the policy has `protect-secrets`. For the credential files, a link, a mount or moving them doesn't help. |

## Certificates

Programs have to trust the job's certificate to reach hosts under `https`, which by default are `github.com` and `api.github.com`. ci-guard adds it to the system's list and sets `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE` and `SSL_CERT_FILE`.

| Works | Fails |
| --- | --- |
| Node.js, Python, curl, git, Docker, and the runner's own versions of Java | Programs with their own certificate list, such as [a Java that the job downloads](#java) |
| Containers whose programs use the variables above | `RUN` steps in a Dockerfile, unless the policy sets `build_proxy: true` |
| | Programs that accept only one certificate for a host |

In enforce mode, the certificate is valid only for the hosts that the policy limits, and other hosts are never decrypted.

### Java

The runner's own versions are from Temurin and use the system's list. `actions/setup-java` takes them if you ask for `temurin` and one of those versions. A Java that the job downloads has its own list. Point it to the system's with this variable, for the job or for a step:

```yaml
env:
  JAVA_TOOL_OPTIONS: -Djavax.net.ssl.trustStore=/etc/ssl/certs/adoptium/cacerts
```

Java then prints the option each time it starts, which can confuse scripts that read the output of `java -version`. If a build sets a list of its own, allow its hosts under `dns`.

## Containers

With `docker: restricted`, a filter in front of Docker refuses what would give a container more access to the VM:

| | |
| --- | --- |
| Mounts | Only from the job's folders under the home folder, its own folders in `/tmp`, tool folders such as `/opt/hostedtoolcache`, and Docker's socket. Read-only also from `/usr`, and single files that everyone can read. |
| Options | No `--privileged`, `--cap-add`, `--device`, `--gpus`, `--security-opt`, `--cgroup-parent` or `--runtime`, and no `host` value for `--network`, `--pid`, `--ipc`, `--uts` or `--userns` |
| Networks and volumes | Only bridge networks with private addresses, and volumes without driver options |
| Everything else | No plugins, swarm or builds by Docker itself. `docker build` uses BuildKit. |

## Stopping a job

When an alert under `kill_on` is raised, ci-guard:

1. closes the network, except for what the runner needs to report the result,
2. ends every process that the job started, containers included,
3. fails the job, and says why in the log and the summary.

Steps with `if: always()` still run, but without a network.
