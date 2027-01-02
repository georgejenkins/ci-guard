---
title: Security model
parent: Concepts
nav_order: 2
---

# Security model

ci-guard assumes that any step of a build may be malicious: a dependency's install script, a compromised action, or the repository's own code. It limits where such a step can send secrets, and shows what it did. [Why ci-guard](../why.md#attacks-it-protects-against) lists the attacks.

## What holds

| Protection | As long as |
| --- | --- |
| Steps reach only what the policy allows | No step becomes root |
| A build can't loosen its own policy | Only people you trust can push to where the policy is: the policy repository and your copy of the action, or the [repository's default branch](../guides/repository-policy.md#who-can-change-the-rules) |
| Alerts and events on the policy server can't be changed by a job | The server isn't compromised |
| Someone notices when ci-guard is stopped | You use a policy server with a GitHub App |

## Root inside the VM

On GitHub-hosted runners, the rules run in the same VM as the build. Whoever is root there can switch them off. Enforce mode therefore removes root access from the job, and fails the job if it finds a way that is still open.

This leaves a risk: an unknown hole in the kernel, or in a program that runs as root. If a step gets through one:

- The gateway notices within 40 seconds that monitoring stopped, and closes the network. A step that is root can prevent that too.
- The policy server gets no more reports and raises `agent-silent`. A step can't stop that, because the server is elsewhere.

The gateway reads what steps send, so it runs with few rights itself: not as root, with no power over the VM except its network settings, without the home folders, and with only the system calls that an ordinary service needs. A hole in it could open the network, but wouldn't by itself make a step root.

A policy can make such holes harder to reach. It can [switch off parts of the kernel](../reference/policy-file.md#parts-of-the-kernel) that builds rarely need, and [limit which programs run](../reference/policy-file.md#programs).

For the most valuable secrets, add a layer outside the VM. [GitHub's own firewall](../guides/github-firewall.md) is one.

{: .warning }
> `privileges: { sudo: true }` and `docker: full` make every step as powerful as root. The rules then only stop programs that don't try to get around them. The job summary says so.

## What it can't stop

- **Sending data to an allowed host.** If a policy allows a host where anyone can store something, a step can send secrets there. Limit such hosts [by method and path](../guides/enforce.md#3-limit-hosts-that-others-can-write-to).
- **Writing to the job's own repository.** A job can push there, or write to its issues, as far as its token allows. Give the job few `permissions`.
- **Other names on a shared server.** For a host that isn't decrypted, the proxy sees only the name in the TLS handshake. List the host under `https` to check the name inside too.
- **The job's log, artifacts and caches.** The runner needs those hosts, so a step can write data there. In a public repository, everyone can read logs and artifacts.
- **Anything before ci-guard starts**, such as service containers and the setup of actions listed before it.
- **Scripts for a program that the job needs.** A list of programs stops a tool that a step downloads. It can't stop what a malicious package does inside `node` or `python3`.
- **A program that poses as another.** Alerts about credential files, and lists of programs, go by a program's name or path. They make an attack harder and easier to notice. The network rules are what keep secrets in.
- **Harm that needs no network**, such as changing what the build produces. [`source-integrity`](../reference/alerts.md#changed-source-files) reports changed source files, but never blocks.

## Pull requests

- A job's name comes from its workflow file. Rules for single jobs hold for what the steps run, but whoever can change the file can give a job the name of another.
- A pull request that edits `.github/ci-policy.yml` doesn't change its own run, because the file is read from the base branch or the default branch.
- A pull request from the same repository can change its workflow file, and remove ci-guard from it. A policy server then raises [`never-checked-in`](../guides/policy-server.md#notice-jobs-that-skip-ci-guard), if the webhook is set up.
- A pull request from a fork can't get an identity token or a ticket, so on a policy server it gets the strict default. Without a server it gets the repository's own policy. GitHub gives it no secrets unless the workflow uses `pull_request_target`.

## Identity tokens and tickets

GitHub gives `id-token: write` to a whole job, and then every step of it can request a token for any service. With a policy server, only the [guard job](../guides/policy-server.md#5-add-a-guard-job-to-each-workflow) needs that. It runs a workflow of the platform team and nothing else, and gets a ticket for each other job, so those don't need the permission.

A job that logs in to a cloud account or a registry with its identity still has it. The account should trust only that job, and not a whole repository or branch. [Jobs that log in or publish](../recipes/index.md#jobs-that-log-in-or-publish) shows how.

A ticket is good for nothing but the policy of a job, and it isn't a secret. Every step of a run can find the tickets of all its jobs on the VM, and the job's log shows its ticket when ci-guard starts. In a public repository, everyone can read that log. So the server accepts one only under these conditions:

- GitHub shows the job that asks as running, in the run that the ticket is from.
- No other job has used the ticket in this attempt. All copies of a job with a matrix share one, and so do the jobs of a reusable workflow.
- It is the first request for this job, or comes from the same agent as the first.

With a stolen ticket, someone could ask in the seconds between a job's start and its agent's request. The job then fails, in monitor mode too, because the agent never goes on with a policy that something else asked for. So the thief can make a job fail, but can't loosen its rules. For a job that runs without ci-guard, they could also ask in its place, and `never-checked-in` isn't raised then. If anything but a job's agent asks with a ticket, the server raises [`ticket-reused`](../reference/alerts.md#from-the-policy-server).

## What is stored

The policy server keeps connections, lookups, requests with method, host and path, the programs that ran, and alerts. Program arguments are kept with all of these except the list of programs. It never gets environment variables, headers, bodies or query strings, and secrets in arguments are removed on the runner first. [Privacy](../reference/job-summary.md#privacy) says what can't be recognized.
