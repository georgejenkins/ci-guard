---
title: How it works
parent: Concepts
nav_order: 1
---

# How it works

![Steps reach allowed hosts only through the gateway. The agent and Tetragon watch the steps, give the gateway its rules, and talk to the policy server.](../assets/how-it-works.svg)

| Part | What it does |
| --- | --- |
| Action | Installs the agent before the first step, and writes the job summary after the last one |
| Agent | Gets the job's policy, matches what happens to steps, and checks that everything still works |
| Tetragon | An open source program that watches processes, files and connections in the kernel, and can stop some of them |
| Gateway | A DNS server and a proxy. The kernel's firewall sends DNS queries and web connections to it, so programs need no settings. |
| Policy server | Runs outside the VM. Gives each job its policy, and keeps events and alerts. |

[Architecture](../architecture/index.md) describes each part: how it [intercepts traffic](../architecture/network.md), [finds the step behind each event](../architecture/events.md), and [gets a job's policy](../architecture/policy.md).

## What happens in a job

1. The action's setup runs before the first step, if it is listed first. It unpacks the agent, checks its SHA-256 and starts it as a system service.
2. The agent downloads Tetragon, checks its SHA-256 and starts it.
3. The agent gets the policy: from the policy server with the ticket that the workflow's [guard job](../guides/policy-server.md#5-add-a-guard-job-to-each-workflow) got for this job, or without a server from the repository's default branch, through GitHub's API. The action tells it the workflow and the job's ID. No step of this job has run yet, so none can change that.
4. It starts the gateway with that policy. In monitor mode with [`tls_visibility`](../reference/policy-file.md#tls_visibility), it also makes the job a certificate authority of its own. The gateway then connects to each server as the program would, passes everything on unchanged, and reads the requests on the way.
5. In enforce mode, it removes root access from the job, puts a filter in front of Docker, and checks that no known way to become root is left. It gives Tetragon the policy's rules for programs, files and the kernel. The kernel then refuses what they rule out before it happens, so nothing has to react in time. BuildKit starts with the first image build, in its own network that leads only to the gateway.
6. While the job runs, every 10 seconds the agent makes sure that events still arrive, that the gateway answers, and that the firewall refuses what it should. It reports this to the policy server and sends it what is new.
7. At the end, the action reads the agent's report and writes the summary. In enforce mode, a failure of ci-guard fails the job.

## Known destinations

The policy server remembers where each workflow goes, separately for each branch and for all tags. Once five runs have finished, a destination that none of them used raises [`new-destination`](../reference/alerts.md).

- Only runs for `push`, `schedule`, `workflow_dispatch` and `release` teach it, because anyone can cause others.
- A run for a pull request is compared with the branch that it would change.
- After a run that can teach, a new destination counts as known. One that wasn't used for 60 days is forgotten.
- Names that the policy covers with a wildcard count as one destination.
- Hosts that GitHub's runner needs never count.

## Known programs

The policy server does the same for programs: once five runs of a workflow have recorded theirs, one that none of them started raises [`new-program`](../reference/alerts.md). The same rules say which runs teach it, and when a program is forgotten.

- Programs are compared by [their path without versions and random names](../reference/job-summary.md#programs).
- The runner's own Node.js never counts, because GitHub's VMs keep it in different folders.
- Those in containers and image builds are kept apart from those that steps start themselves.
- A changed build often starts something new, so expect this alert after such a change. Something that starts from `/tmp`, or a shell below a tool that never used one, deserves a closer look.
- Programs are compared by path, and not by their content.
