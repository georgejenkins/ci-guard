---
title: Programs, files and steps
parent: Architecture
nav_order: 2
---

# How programs, files and steps are followed

The gateway sees the network. The kernel tells the agent what programs do. The agent puts both together, and finds the step behind each event.

![The agent takes events from Tetragon and the gateway, and the names of steps and containers from the runner's log and Docker. It removes secrets, finds the program and the step, and compares with the policy. The results are the job summary, alerts and events on the policy server.](../assets/events.svg)

## How Tetragon sees what processes do

[Tetragon](https://tetragon.io/) attaches small programs to functions inside the kernel, with a technique called eBPF. Every process has to go through these functions to start a program, open a file or connect to something. When one does, Tetragon gets the arguments, the process and its parents, and sends them to the agent.

In enforce mode, Tetragon can also make the function fail. The process then gets the error "Operation not permitted", and what it tried doesn't happen.

| The kernel's function | What a call means | What enforce mode can stop |
| --- | --- | --- |
| `security_bprm_check` | A program is about to start | Programs that the policy doesn't list, and hidden ones |
| `tcp_connect`, `ip_send_skb`, `ip6_send_skb` | A connection or packet leaves | Nothing here. The firewall does that. |
| `security_socket_connect` | A program connects to something, such as Docker | TCP connections past the gateway, before a packet is sent |
| `security_socket_create` | A program opens a raw socket or one of a rare kind | Rare kinds, if the policy says so |
| `security_file_open` | A program opens a credential file, another process's environment, or a file of the runner | Reading the runner's credentials, and writing to its files |
| `security_inode_rename`, `security_inode_unlink`, `security_inode_setattr` | A file is moved, deleted or cut short | Changes to downloaded actions and to the runner's files |
| `security_ptrace_access_check` | A process reads another one's memory | Access to the runner and to ci-guard |
| `security_task_kill` | A process sends a signal to ci-guard | The signal |
| `security_bpf`, `security_kernel_read_file`, `security_kernel_load_data` | A process loads an eBPF program, a kernel module or another kernel | All of these, for the job's own processes |
| `security_create_user_ns`, `io_uring_setup` | A process makes a user namespace or uses `io_uring` | Both, if the policy says so |

[`tetragon`](../reference/policy-file.md#tetragon), [`programs`](../reference/policy-file.md#programs) and [parts of the kernel](../reference/policy-file.md#parts-of-the-kernel) in the policy choose what is stopped. [Alerts](../reference/alerts.md) lists what each of these raises.

## Other sources

| Source | What the agent takes from it |
| --- | --- |
| The gateway | Lookups, web requests and refused packets |
| The runner's log | The name of each step, and the ID of the process that runs it |
| Docker | The name and image of each container, and when it was created and started |
| The files behind `GITHUB_ENV` and `GITHUB_PATH` | The [risky settings](../reference/alerts.md#risky-settings) that a step leaves for later ones |
| The files that git checked out | Which of them [changed](../reference/alerts.md#changed-source-files), if the policy has `source-integrity` |

## How events are matched to steps

The runner's own log has the name and the process ID of each step. Everything that a process starts belongs to the same step, even if it detaches. For a connection that `npm` makes, the agent follows the parents back to the runner:

```text
Runner.Worker
└─ bash           the process of the step "Install", from the runner's log
   └─ npm ci
      └─ node     connects from port 41230 to 203.0.113.10:443
```

The gateway reports a request to `registry.npmjs.org` from port 41230. The agent puts the two together, and the summary shows the request under the step "Install", made by `node`.

- **Containers** aren't started by a step's process but by Docker. They belong to the step that was talking to Docker at the time.
- **Lookups and requests** are matched to the program that made them by their source port.
- If neither works, the step that ran at the time is shown as "(likely)".

## What is done with an event

1. **Secrets are removed** from program arguments, hostnames and paths, before anything is kept. [Privacy](../reference/job-summary.md#privacy) says what is never collected.
2. **Events that belong together become one entry**, with a count. A package manager that opens a hundred connections to one host takes one line.
3. **The policy is compared.** In monitor mode, the summary shows what enforce mode would block. An action that looks like an attack raises an [alert](../reference/alerts.md).
4. **An alert under [`kill_on`](../reference/enforce-mode.md#stopping-a-job) stops the job.** The agent closes the network and ends the job's processes.
5. **The results go out**: to the job summary at the end, and to the policy server while the job runs.
