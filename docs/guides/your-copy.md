---
title: Make your own copy of the action
parent: Guides
nav_order: 2
---

# Make your own copy of the action

The released action applies [the policy that a repository has](repository-policy.md). To set rules for repositories, you need your own copy of the action. It says which policy server applies, or what the most is that a repository can allow itself. These settings are files in the copy and not action inputs, because then a workflow could choose its own rules.

## Create it

1. Create a repository that only your platform team can push to, such as `example-org/ci-guard`.
2. Copy these three things from the [latest release](https://github.com/georgejenkins/ci-guard/releases/latest) into your repository:

   | File | Purpose |
   | --- | --- |
   | `action.yml` | Tells GitHub how to run the action |
   | `dist/` | The built programs, which only a release has. The action checks the agent's SHA-256 before it starts it. |
   | `config.json` | Your settings |

   ```console
   $ git clone --depth 1 --branch v1.2.3 https://github.com/georgejenkins/ci-guard source
   $ cp -r source/action.yml source/dist source/config.json ci-guard/
   ```

   Before you copy them, [check the release](https://github.com/georgejenkins/ci-guard/blob/HEAD/SECURITY.md#check-a-release). This proves that ci-guard's own workflow built the files in `dist/`.

   For a policy server, you also need [identify.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/identify.yml), which [its guide](policy-server.md#4-connect-the-action) explains.
3. Set up [a policy server](policy-server.md) or [standalone mode](standalone.md), and change `config.json` as those guides say.
4. If the repository is private, allow your other repositories to use it under **Settings > Actions > General > Access**.

## Use it

Workflows refer to it by the full ID of a commit:

```yaml
steps:
  - uses: example-org/ci-guard@<commit SHA>
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```

With a policy server, each job also needs [a ticket](policy-server.md#5-add-a-guard-job-to-each-workflow).

A job uses the settings in that commit. After you change `config.json`, `settings.yml` or `maximum-policy.yml`, update the commit in every workflow.

## Update it

[Check the release](https://github.com/georgejenkins/ci-guard/blob/HEAD/SECURITY.md#check-a-release) that you want, and copy its `action.yml` and `dist/` again. Keep your own `config.json` and policy files. If `examples/server/identify.yml` has changed, copy it too, and set `SERVER` in it again. Update the policy server before the workflows. Try the new version in one workflow before you update the others.
