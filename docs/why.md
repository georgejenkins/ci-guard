---
title: Why ci-guard
nav_order: 2
---

# Why ci-guard

A build runs a lot of code that nobody on your team wrote: actions, packages with their install scripts, and tools that a step downloads. ci-guard limits what that code can reach, and shows you what it did.

## The problem

- **Every step is trusted with everything.** All steps of a job run as the same user, who can become root with `sudo` on GitHub's runners. So a package that `npm ci` installs can read what an earlier step left behind, and even the memory of the runner, which holds the job's secrets.
- **A job has valuable secrets.** Registry tokens, cloud credentials, signing keys and a token for your repository often pass through the same job.
- **Nothing limits where a step connects.** By default, a job can send data to any server.
- **You don't see it.** The log has only what a step prints. A stolen token usually leaves no trace there.

Pinning actions to a commit, lock files and code review decide which code gets in. ci-guard is for when something bad gets in anyway.

## What it helps you do

| You want to | ci-guard |
| --- | --- |
| Know what your builds do | Lists the [connections, lookups, programs and alerts](reference/job-summary.md) of each step in the job summary. It takes [one line in a workflow](get-started.md). |
| Keep secrets from leaving | Lets a job reach [only the hosts in its policy](examples/network.md), and if you want, only some requests to them |
| Keep secrets from being read | Refuses access to [the runner's memory and its credential files](examples/files.md#protect-the-runners-secrets), and reports programs that read [other token files](reference/alerts.md#credential-files) |
| Keep one step from taking over the next | Refuses changes to [downloaded actions](examples/files.md#protect-downloaded-actions), and reports [risky settings](reference/alerts.md#risky-settings) for later steps |
| Notice that a build has changed | With a policy server, raises an alert when a workflow goes [somewhere new](concepts/how-it-works.md#known-destinations) or starts [a new program](concepts/how-it-works.md#known-programs) |
| Give each job only what it needs | Takes the rules from [a file in the repository](guides/repository-policy.md), with an entry for each job that differs. A step or a pull request can't change them for its own run. |
| Set rules that a repository can't loosen | Takes them from [a policy server](guides/policy-server.md) that the platform team runs. A repository can only tighten them. |
| Find out who was affected by an attack | Keeps [what every job did](guides/events.md) for 60 days on the policy server, so you can search it for a host or a program |

## Attacks it protects against

| What malicious code does | Monitor mode | Enforce mode |
| --- | --- | --- |
| Sends secrets to its own server | The host is in the summary | Blocked |
| Gets around a list of hosts: with an IP address, its own DNS server, DNS queries that carry data, QUIC, or another name in the request | The connections and lookups are in the summary | Blocked |
| Puts secrets into a new repository, a gist or someone else's repository on GitHub | The summary has GitHub's host. With [`tls_visibility`](reference/policy-file.md#tls_visibility), it also has the method and path of each request, such as `POST` `/gists`. | Blocked. A job can only write to its own repository, unless the policy says otherwise. |
| Reads secrets from the runner's memory | An alert | Blocked, with an alert |
| Collects SSH keys, cloud credentials and registry tokens from files | An alert | An alert. The files can be read, but sent only to hosts that the policy allows. |
| Changes an action that a later step uses | An alert | Blocked, with an alert |
| Sets a variable or adds a program that later steps use | An alert | An alert |
| Downloads another program, such as a miner | The host and the program are in the summary | Blocked if the host isn't in the policy. A [list of programs](examples/programs.md) stops others too. |
| Hides a program, by running it from memory or deleting its file | An alert | Blocked, with an alert. [One way](reference/alerts.md#hidden-programs) only raises the alert. |
| Becomes root through `sudo` or a container | Not blocked | Blocked, unless the policy allows it |
| Changes source files before they are compiled | An alert, with [`source-integrity`](examples/files.md#notice-changed-source-files) | The same |
| Changes the repository's policy in a pull request | No effect on its own run | The same |
| Stops ci-guard | An alert | Blocked. If it succeeds, the job fails and the policy server raises an alert. |

## Real attacks

These happened. ci-guard hasn't been run against the malware itself, but its tests use the same techniques on GitHub's runners.

### A popular action was changed: tj-actions, March 2025

Attackers pointed the version tags of `tj-actions/changed-files`, which over 23,000 repositories used, to a malicious commit. It downloaded a script from `gist.githubusercontent.com`, read the secrets from the runner's memory as root, and printed them into the job's log. In public repositories, everyone could read them. ([Advisory](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3))

In enforce mode, this fails three times over: the script's host isn't in the policy, `sudo` doesn't work, and the runner's memory can't be read. In monitor mode, you get the alert `runner-memory-access`, and the host is in the summary.

### A security scanner stole credentials: Trivy, March 2026

Attackers replaced 76 of the 77 version tags of `aquasecurity/trivy-action`, and released a malicious Trivy. It read the runner's memory, and searched more than 50 places for SSH keys and cloud credentials. It sent them to a host whose name looked like the vendor's. If that failed, it could put them into a new public repository in the victim's account. ([Advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23))

In enforce mode, the memory can't be read, and neither way out works: the host isn't in the policy, and a job can't create repositories unless the policy allows it. Reading the credential files raises `credential-access`.

### A worm spread through npm packages: Shai-Hulud, 2025

Hundreds of npm packages got a script that runs during `npm install`. It collected secrets, uploaded them to a new public repository in the victim's account, and used stolen npm tokens to infect more packages. ([Analysis by Unit 42](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/))

In enforce mode, the script still runs, and sees the variables of its own step. But it can't create the repository. If the policy allows [only `GET` requests](examples/network.md#allow-only-some-requests) to `registry.npmjs.org`, it can't publish packages either.

### A script from a vendor was changed: Codecov, 2021

For two months, a script that many builds downloaded and ran also sent their environment variables to a server of the attacker. A customer noticed only because the script's checksum was wrong. ([Codecov's report](https://about.codecov.io/security-update/))

In enforce mode, that server can't be reached. In monitor mode it is in the summary, and a policy server raises `new-destination` for a workflow that it already knows.

### The build itself was changed: SolarWinds, 2020

Malware on a build server waited for the compiler, replaced one source file while it ran, and put the original back. The product was then signed and shipped with a backdoor. ([Analysis by CrowdStrike](https://www.crowdstrike.com/en-us/blog/sunspot-malware-technical-analysis/))

That was a Windows server, where ci-guard doesn't run. For the same trick in a job on Linux, `source-integrity` reports which program changed which file. It doesn't block the change.

## What it doesn't do

- It doesn't tell good code from bad. It limits what any code can do.
- A step can still send data to hosts that the policy allows, and write to the job's log. Keep policies narrow.
- On GitHub's runners, the rules run inside the VM. Enforce mode closes the known ways to become root, but a hole in the kernel could still get past it.
- It doesn't replace pinned actions, short-lived credentials and few `permissions`. They leave less to steal.

[The security model](concepts/security-model.md) has the details.

[Monitor your first job](get-started.md){: .btn .btn-primary }
