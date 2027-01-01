---
title: Alerts
parent: Reference
nav_order: 2
---

# Alerts

Alerts show in the job summary, whatever the mode is. With a policy server, they are also in the server's log and history. Those marked **high** also show as a warning on the run's page, because builds have hardly any good reason to do this.

## From a job

| Alert | | Meaning | In enforce mode |
| --- | --- | --- | --- |
| `runner-memory-access` | high | A process opened the memory of the GitHub runner, which holds the job's secrets. | Blocked by `protect-secrets` |
| `tampering` | high | Something stopped ci-guard or tried to, tried to read its memory, or wrote to the runner's log, from which ci-guard learns the names of steps. | Blocked for steps by `protect-secrets`, and by `protect-actions` for the log |
| `ebpf-load` | high | A program was loaded into the kernel. | Blocked by `protect-secrets` for steps |
| `kernel-module-load` | high | A kernel module or another kernel was loaded. | Blocked by `protect-secrets` for steps |
| `process-memory-access` | | A process attached to another process, as debuggers do. | Not blocked |
| `process-environment-access` | | A process read the environment variables of another one. They often hold secrets. `ps` only raises this with an option that shows them, such as `ps auxe`. | Not blocked |
| `credential-access` | | A process opened a [file with a key or a token](#credential-files) that it doesn't usually need. | Only the runner's own are blocked |
| `hidden-program` | | A step ran a program [in a way that hides what it is](#hidden-programs). | Blocked by `hidden-programs`, except through the dynamic loader |
| `program-not-allowed` | | A step started a program [that the policy doesn't allow](#programs-outside-the-policy). | Blocked |
| `kernel-feature-not-allowed` | | A step used a [part of the kernel](policy-file.md#parts-of-the-kernel) that the policy switches off. | Blocked |
| `risky-setting` | | A step left something for later steps that [changes what they run or trust](#risky-settings). | Not blocked |
| `raw-socket` | | A process opened a raw or packet socket. | Not blocked, but the firewall refuses what it sends |
| `root-gained` | high | A step's process that is root started a program, although the policy doesn't allow `sudo`. It has found a way around the lock-down. Only in enforce mode. | Not blocked, but the network stays limited |
| `action-changed` | | A step changed an action that the runner had downloaded, or one of the runner's programs. Later steps use both. | Blocked by `protect-actions` |
| `source-changed` | | A file from the repository changed after its checkout. Only with [`source-integrity`](#changed-source-files). | Not blocked |
| `new-destination` | | A step went somewhere that [earlier runs](../concepts/how-it-works.md#known-destinations) of its workflow didn't. Only with a policy server. | Only if the policy doesn't list the host |
| `new-program` | | A step or a container started a program that [earlier runs](../concepts/how-it-works.md#known-programs) of its workflow didn't. Only with a policy server. | Not blocked |

"(blocked)" after an alert means that the attempt failed. The alert also shows which programs led to it, such as `npm › sh › curl`. All of these names can be used under `kill_on`.

In a container, what `protect-secrets` and `hidden-programs` cover is reported and mostly not blocked, because containers don't descend from the runner. The [Docker filter](enforce-mode.md#containers) keeps a container from most of what `protect-secrets` covers.

### Credential files

| File | Programs that raise no alert |
| --- | --- |
| The runner's own credentials | None |
| `~/.ssh/id_rsa`, `~/.ssh/id_ecdsa` and `~/.ssh/id_ed25519` | `ssh`, `scp`, `ssh-add` and others of OpenSSH |
| `~/.aws/credentials` | The AWS CLI, Terraform |
| `~/.azure/msal_token_cache.json`, `~/.azure/service_principal_entries.json` | The Azure CLI |
| `gcloud/credentials.db`, `gcloud/access_tokens.db`, `gcloud/application_default_credentials.json` | `gcloud`, and Terraform for the last one |
| `~/.kube/config` | `kubectl`, Helm and other tools for Kubernetes, the CLIs of AWS, Azure and Google Cloud, Terraform |
| The token that `actions/checkout` keeps in the runner's temporary folder | git and Node.js |
| `.npmrc` | Node.js and its package managers, git, Docker and other image tools, and `cp`, `rsync`, `tar` and `zip`, because projects have such a file too |
| `~/.docker/config.json` | Docker and other image tools, Node.js, Java, the Azure CLI, `gcloud` |
| `~/.netrc` | git, curl, wget, Go, Bazel, Python and its package managers |
| `~/.pypirc` | Python and its package managers |
| `~/.git-credentials`, `~/.config/gh/hosts.yml` | git, and `gh` |
| `~/.m2/settings.xml`, `~/.cargo/credentials.toml`, `~/.gem/credentials` | Java and Maven, Cargo, Ruby and Bundler |

A file counts in every folder, not only in the home folder. Apart from the runner's own and the one of `actions/checkout`, the list comes from [defaults.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/internal/policy/defaults.yml). A policy can add files to it, and programs to its files, with [`credentials`](policy-file.md#credentials).

Only reading counts, so a step can write such a file. ci-guard goes by the program's name. A malicious program can call itself `node`, and a script that Node.js runs is Node.js. So this finds careless thieves, not careful ones.

### Hidden programs

Malware often runs from memory, or deletes its own file, so that nobody can look at it later. Compilers and package managers don't. The alert says which of these it was:

- **It ran from memory.** The program never had a file.
- **Its file was deleted** before it started.
- **Its path is too long to read**, which takes more than 4,000 characters.
- **The dynamic loader ran it.** With `ld-linux-x86-64.so.2 PROGRAM`, only the loader shows as the program. Some tools have a good reason for that, so it isn't blocked. Asking the loader only for its version, as `uv` does, raises no alert.

### Programs outside the policy

Only a policy with [`programs`](policy-file.md#programs) raises `program-not-allowed`. It names the program that was started and the one that started it. In monitor mode, "(enforce mode would block it)" follows the alert, and the program runs.

`kernel-feature-not-allowed` says which part of the kernel it was. Some programs try such a part first and go on without it. If the step still works, the alert is harmless. Node.js and `dig` always try `io_uring`, so there is no alert for these.

### Risky settings

A step can set variables and add folders to `PATH` for later steps, with `GITHUB_ENV` and `GITHUB_PATH`. The alert says what it was, but never a variable's value:

| What a step leaves | When it counts |
| --- | --- |
| `LD_PRELOAD`, `LD_AUDIT`, `GCONV_PATH`, `BASH_ENV`, `SHELLOPTS`, `PYTHONHOME`, and shell functions (`BASH_FUNC_*`) | Always. They make other programs load code. |
| `LD_LIBRARY_PATH` | With a folder outside `/opt` and `/usr` |
| `PERL5OPT`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS` | With an option that loads code, such as `-javaagent` |
| `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_ASKPASS`, `SSH_ASKPASS`, `GIT_EXEC_PATH`, `GIT_EXTERNAL_DIFF`, `GIT_PROXY_COMMAND`, `GIT_TEMPLATE_DIR`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_CONFIG_COUNT`, `GIT_CONFIG_PARAMETERS` | Always. They change what git runs. |
| `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `http_proxy`, `https_proxy`, `all_proxy` | Always |
| `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `GIT_SSL_CAPATH` | With other certificates than the system's or ci-guard's |
| `GIT_SSL_NO_VERIFY` | Always. It turns a check off. |
| `NODE_TLS_REJECT_UNAUTHORIZED`, `PYTHONHTTPSVERIFY` | With `0`, which turns a check off |
| `ACTIONS_ALLOW_UNSECURE_COMMANDS` | Always. It lets a step's output set variables. |
| A folder in `PATH` | If it has one of these programs, or gets one later: `awk`, `bash`, `cat`, `chmod`, `cp`, `curl`, `docker`, `env`, `find`, `git`, `gpg`, `grep`, `gzip`, `ls`, `mkdir`, `mv`, `rm`, `sed`, `sh`, `ssh`, `sudo`, `tar`, `unzip`, `wget`, `xargs`. The same goes for folders of `PATH` in the home folder, such as `~/.local/bin`. |

The list comes from [defaults.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/internal/policy/defaults.yml). A policy can add variables and programs to it with [`risky_settings`](policy-file.md#risky_settings).

Some actions have a good reason to do this. One that sets up a deploy key often sets `GIT_SSH_COMMAND`, for example. Your policy can [expect that alert](#expected-alerts).

### Expected alerts

If a build has a good reason for an alert, list it under [`expected_alerts`](policy-file.md#expected_alerts) in the policy, with the reason. Then it:

- moves to **Alerts that the policy expects** in the job summary, with the reason
- doesn't stop a job through `kill_on`
- isn't in the server's log. The server's history keeps it.

It changes nothing about what is blocked. These alerts can't be expected, because no build should raise them: those marked **high**, and `action-changed`.

### Very many alerts

A step can raise thousands of alerts, by accident or to hide one among them. ci-guard keeps the details of the first 5,000 different ones, and beyond that of at least 100 of each kind. So many harmless alerts of one kind can't push out a rare one of another. Expected alerts count as kinds of their own.

The summary then says what is missing:

```text
This report is incomplete.
- The job raised more alerts than the agent keeps, so the details of some are missing.
- Not kept: 1240 more credential-access alerts.
```

For `kill_on` and the policy server's log, an alert whose details weren't kept counts like any other. Up to `v0.5.1`, this isn't so: only the first 5,000 count, whatever their kind, and the summary doesn't have the numbers.

## From the policy server

Nothing inside a job can take these back.

| Alert | Meaning |
| --- | --- |
| `agent-silent` | There was no report from the job's agent for 35 seconds, and GitHub says that the job still runs. |
| `monitoring-stopped` | The agent says that it no longer sees what steps do. |
| `never-checked-in` | A job ran for 5 minutes, or to its end, without asking for its policy. This needs [the GitHub App's webhook](../guides/policy-server.md#notice-jobs-that-skip-ci-guard). |

`agent-silent` needs a GitHub App. Without one, the server can't tell a job that ended from one whose agent was stopped.

## Changed source files

With `source-integrity` under `tetragon`, `source-changed` says which program changed a file that git had checked out. Formatters and code generators have good reasons to do that, so check whether the program and the file fit together.

- It covers every work tree that git fills in the job's workspace after ci-guard started, and submodules. Files that git doesn't track don't count. Neither do changes that git makes in the step that checked them out.
- Naming the program starts a few seconds after the checkout and covers up to 10,000 files and folders. Other changes are found by comparing the files with git's index every 30 seconds and at the end. Such an alert has no program.
- A program that changes many files gets 20 alerts, and then one that says "more files". The same goes for `action-changed`.
