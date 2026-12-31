---
title: Protect secrets and files
parent: Examples
nav_order: 3
---

# Protect secrets and files

The first three need no setting. `protect-secrets` and `protect-actions` are on unless a policy lists others under [`tetragon`](../reference/policy-file.md#tetragon).

## Protect the runner's secrets

The runner's program has every secret of the job in its memory. Attacks on popular actions have read them from there.

```yaml
- name: Read the runner's memory
  run: head -c 1 "/proc/$(pgrep -x Runner.Worker)/mem"
```

| Alert | Step | Program | Detail |
| --- | --- | --- | --- |
| **Accessed the memory of the GitHub runner, which holds the job's secrets** (blocked) | Read the runner's memory | `bash › head` | `process 2099` |

With [`kill_on`](alerts.md#stop-a-job-on-an-alert), this ends the job.

## Notice who reads tokens

When a program opens a file with a token, although it doesn't usually need it, there is an alert. It isn't blocked, because a build can have a good reason.

```yaml
- name: Read a token
  run: cat ~/.npmrc
```

| Alert | Step | Program | Detail |
| --- | --- | --- | --- |
| Opened a credential file | Read a token | `bash › cat` | `/home/runner/.npmrc` |

`npm` raises no alert for the same file. [Credential files](../reference/alerts.md#credential-files) lists all files and the programs that can read them.

## Watch your own token files

Tell ci-guard about the files of your own tools, and about more programs that read a known file:

```yaml
credentials:
  - file: ~/.config/acme/token
    programs: [acme]
  - file: ~/.kube/config
    programs: [k9s]
```

```yaml
- name: Read a tool's token
  run: |
    mkdir -p ~/.config/acme
    echo secret > ~/.config/acme/token
    head -c 3 ~/.config/acme/token
```

| Alert | Step | Program | Detail |
| --- | --- | --- | --- |
| Opened a credential file | Read a tool's token | `bash › head` | `/home/runner/.config/acme/token` |

`acme` raises no alert. If many repositories use the tool, put this in [`settings.yml`](../reference/policy-file.md#settings-for-every-job).

## Protect downloaded actions

GitHub downloads all actions before the first step, and every step can write to them. A malicious step could change one that runs later with more secrets.

```yaml
- name: Change a later action
  run: echo 'steal()' >> ~/work/_actions/actions/checkout/3d3c42e5aac5ba805825da76410c181273ba90b1/dist/index.js
```

| Alert | Step | Program | Detail |
| --- | --- | --- | --- |
| Changed an action or a runner program that later steps use (blocked) | Change a later action | `bash` | `actions/checkout/3d3c42e5aac5ba805825da76410c181273ba90b1/dist/index.js` |

## Notice settings that change later steps

A step can leave variables and programs for later steps. ci-guard reports those that change what they run or trust, and never shows the value:

```yaml
- name: Leave a setting
  run: echo "GIT_SSH_COMMAND=/tmp/evil" >> "$GITHUB_ENV"
```

| Alert | Step | Program | Detail |
| --- | --- | --- | --- |
| Left a setting that changes what later steps run or trust | Leave a setting | `bash` | `GITHUB_ENV sets GIT_SSH_COMMAND` |

[Risky settings](../reference/alerts.md#risky-settings) has the full list. Add the variables and programs that matter in your builds:

```yaml
risky_settings:
  variables:
    - name: PIP_INDEX_URL
  programs: [kubectl]
```

```yaml
- name: Send pip elsewhere
  run: |
    echo "PIP_INDEX_URL=https://pypi.example.net/simple" >> "$GITHUB_ENV"
    mkdir -p /tmp/bin
    cp /usr/bin/true /tmp/bin/kubectl
    echo /tmp/bin >> "$GITHUB_PATH"
```

| Alert | Step | Program | Detail |
| --- | --- | --- | --- |
| Left a setting that changes what later steps run or trust | Send pip elsewhere | `bash` | `GITHUB_ENV sets PIP_INDEX_URL` |
| Left a setting that changes what later steps run or trust | Send pip elsewhere | `bash` | `/tmp/bin replaces kubectl` |

## Notice changed source files

This one has to be listed. It never blocks, because formatters and code generators change files too:

```yaml
tetragon: [proxy-only-egress, protect-secrets, hidden-programs, protect-actions, source-integrity]
```

```yaml
- name: Change the source
  run: echo 'backdoor()' >> app/README.md
```

| Alert | Step | Program | Detail |
| --- | --- | --- | --- |
| Changed a source file after it was checked out | Change the source | `bash` | `app/README.md` |
