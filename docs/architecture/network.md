---
title: Network traffic
parent: Architecture
nav_order: 1
---

# How network traffic is intercepted

Programs need no settings for ci-guard. The kernel's firewall changes where their traffic goes.

![The firewall sends port 53 to the gateway's DNS server, and ports 80 and 443 to its proxy. In enforce mode it refuses all others. Tetragon records which program made each connection.](../assets/traffic.svg)

1. A program looks up a name or opens a connection. Tetragon records the program, its process ID, its source port and the address.
2. The firewall redirects DNS queries to the gateway's DNS server, and web connections to its proxy.
3. The gateway asks the kernel where the program wanted to go. It decides what the policy allows, and makes a connection of its own. The firewall recognizes the gateway's connections by a mark, and doesn't redirect them again.
4. The gateway tells the agent what it saw. The agent finds the program by the source port.

The same rules hold for containers, because their traffic passes through the VM's firewall too.

## What happens to each kind of traffic

| Traffic | Monitor mode | Enforce mode |
| --- | --- | --- |
| DNS queries, to port 53 | The DNS server passes them on to the server that the program chose, and records the answer. Names on the central blocklist don't exist. | Only names that the policy allows are looked up, with the VM's own DNS servers. Others don't exist. |
| Web connections, to ports 80 and 443 | They go through the proxy if the policy has `tls_visibility` or there is a central blocklist. Otherwise they go straight to the host, and Tetragon records them. | They always go through the proxy, which refuses hosts that the policy doesn't list. |
| Other ports | Not redirected. Tetragon records them. | Refused by the firewall. The gateway reports the attempt. |
| Services on the VM itself | Not affected | Not affected |

For a connection that doesn't go through the proxy, the agent takes the host's name from the lookup that returned the address.

The firewall's rules are a table of their own in [nftables](https://wiki.nftables.org/), called `ci-guard`. In monitor mode, the kernel removes them if the gateway stops, and the job goes on as if ci-guard weren't there. In enforce mode they stay, and lead nowhere until the gateway is back.

## What the proxy reads

Most web connections are encrypted with TLS. Each begins with the name of the host, which is readable. In enforce mode, this name and the policy decide what the proxy does:

![A host that the policy doesn't list is refused. One under dns is passed on encrypted. One under https is decrypted, and the method and path of each request are checked.](../assets/web-connection.svg)

| Where the policy has the host | What the proxy does | What it can read |
| --- | --- | --- |
| Nowhere | Refuses the connection | The host |
| Under `dns` | Connects to the host and passes the encrypted data on | The host |
| Under `https` | Decrypts the connection and checks each request. It passes allowed ones on through an encrypted connection of its own, for which it checks the host's certificate. | The host, method and path of each request are checked and recorded. Headers, bodies and query strings pass through and are never recorded. |

The proxy looks up the host itself, and doesn't use the address that the program chose. A program therefore can't pair an allowed name with another address.

For connections without encryption, to port 80, the proxy reads the host from each request.

## The job's certificate

To decrypt a connection, the proxy has to answer in place of the host, with a certificate that the program accepts:

1. Before the first step, the agent makes a certificate authority for this one job. In enforce mode, it is valid only for the hosts that the policy limits.
2. The agent adds it to the VM's list of trusted certificates, and sets [variables](../reference/enforce-mode.md#certificates) for programs that have their own list.
3. The gateway uses it to sign a certificate for each host that it decrypts.

Only root can read the authority's key. It is gone with the VM when the job ends.

## Reading requests in monitor mode

With [`tls_visibility`](../reference/policy-file.md#tls_visibility), the proxy reads requests without changing what the job does:

1. It connects to the address that the program chose, and checks the host's certificate.
2. It answers the program with a certificate of the job's authority.
3. It passes all data on unchanged in both directions, and reads the method, host and path of each request on the way.

If it can't do this for a connection, the connection stays encrypted and works as usual. The summary says [why](../troubleshooting.md#a-connection-stayed-encrypted).

## Example

A job has this policy:

```yaml
version: 1
mode: enforce
https:
  - { host: registry.npmjs.org, methods: [GET, HEAD] }
```

Three commands in a step show where each request ends:

| Command | Decided by | Result |
| --- | --- | --- |
| `curl https://registry.npmjs.org/left-pad` | The proxy: the host is listed, and so is `GET` | Passed on |
| `curl -X PUT https://registry.npmjs.org/left-pad` | The proxy: the host is listed, but not `PUT` | Status 403: "ci-guard blocked this request, because the policy doesn't allow this method and path." |
| `curl https://example.org` | The DNS server: the name isn't listed | "Could not resolve host". No connection is made. |

[`ci-guard explain`](../reference/cli.md#explain) says what a policy does with a request, without running a job.

## Docker and image builds

In monitor mode, Docker works as it always does. In enforce mode:

- **Docker's socket leads to a filter** in the agent. It passes on the requests that the policy allows, adds ci-guard's certificate to new containers, and refuses the rest.
- **`docker build` uses BuildKit** instead of Docker. BuildKit's network has one way out, a virtual cable to the VM. The firewall sends what comes through it to the gateway.

[Enforce mode](../reference/enforce-mode.md#containers) lists what containers can do.
