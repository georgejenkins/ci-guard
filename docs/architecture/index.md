---
title: Architecture
nav_order: 9
has_children: true
has_toc: false
---

# Architecture

How ci-guard is built: what each part does, how it sees and stops what a job does, and how the parts work together. For a short overview, read [How it works](../concepts/how-it-works.md).

- [Network traffic](network.md): how ci-guard intercepts lookups and connections, and what it can read
- [Programs, files and steps](events.md): what it learns from the kernel, and how it finds the step behind each event
- [Policy and reports](policy.md): how a job gets its policy, and where the results go

## The parts

![On the job's VM, the kernel reports what steps do to Tetragon and sends their traffic to the gateway. The agent connects these with the action and the policy server.](../assets/architecture.svg)

The colored parts belong to ci-guard. All but the policy server run on the job's VM.

| Part | Runs as | What it does |
| --- | --- | --- |
| Action | Node.js, in hooks before the first step and after the last one | Starts the agent, tells it which job it is in, and writes the job summary |
| Agent | A system service, as root | Gets the policy and starts the other parts with it. Finds the step behind each event, raises alerts, and reports to the policy server. |
| Gateway | A system service of its own. It isn't root, and can change nothing but the network. | Sets the firewall's rules, answers DNS queries, and passes on or refuses web connections |
| [Tetragon](https://tetragon.io/) | A process of the agent, as root | Tells the agent what processes do. Makes the kernel refuse what the policy rules out. |
| Docker filter | A part of the agent, in enforce mode | Checks each request to Docker, and refuses what would give a container more access to the VM |
| BuildKit | A service with its own users and network, in enforce mode | Builds images without root on the VM |
| Policy server | A container that you run | Chooses each job's policy, keeps events and alerts, and notices jobs whose agent is silent |

## Which part does what

| Task | Part |
| --- | --- |
| See which programs run, which files they open and where they connect | Tetragon |
| See the names that they look up | Gateway, in its DNS server |
| See the hosts, methods and paths of web requests | Gateway, in its proxy |
| Block names, hosts and requests | Gateway |
| Block all other traffic | The kernel's firewall, with the gateway's rules |
| Block programs, changes to files and parts of the kernel | The kernel, with Tetragon's rules |
| Limit what a job can do with Docker | Docker filter |
| Remove `sudo` and other ways to become root | Agent, before the first step |
| Find the step and the program behind each event | Agent |
| Remove secrets from what is recorded | Agent, before anything is kept or sent |
| Compare a job with earlier runs of its workflow | Policy server |

## Why the parts are separate

- **The gateway reads what steps send**, so it has few rights. It goes on filtering if the agent stops.
- **The kernel does the blocking.** It refuses an action before it happens, so nothing has to react in time. In enforce mode its rules stay in place when the gateway or Tetragon stops.
- **The policy server is outside the VM**, so no job can change what it has recorded.

The parts also watch each other. Every 10 seconds, the agent checks that events from Tetragon arrive, that the gateway answers and that the firewall refuses what it should. If the gateway no longer hears from the agent in enforce mode, it closes the network. If the policy server doesn't hear from it, it raises `agent-silent`. [When something fails](../concepts/failures.md) says what each failure means for a job.

## Where the code is

| Part | Folder |
| --- | --- |
| Action | [`action`](https://github.com/georgejenkins/ci-guard/tree/HEAD/action) |
| Agent | [`internal/agent`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/agent), with [`lockdown`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/lockdown) for root access |
| Gateway | [`internal/gateway`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/gateway), with [`resolver`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/resolver) for DNS and [`netfilter`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/netfilter) for the firewall |
| Rules for Tetragon | [`internal/tetragon/policies`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/tetragon/policies) |
| Finding steps, and the report | [`internal/monitor`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/monitor), with [`runnerlog`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/runnerlog) and [`redact`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/redact) |
| Docker filter and BuildKit | [`internal/docker`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/docker) and [`internal/builder`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/builder) |
| Policies | [`internal/policy`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/policy) |
| Policy server | [`internal/server`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/server), and [`internal/api`](https://github.com/georgejenkins/ci-guard/tree/HEAD/internal/api) for what agents send to it |

The agent, the gateway and the service that runs BuildKit are one program, which the action has in its release. [CONTRIBUTING.md](https://github.com/georgejenkins/ci-guard/blob/HEAD/CONTRIBUTING.md) says how to build and test it.
