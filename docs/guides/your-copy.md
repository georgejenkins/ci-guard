---
title: Make your own copy of the action
parent: Guides
nav_order: 1
---

# Make your own copy of the action

Enforce mode needs your own copy of the action. The copy says which policy server applies, or that repositories bring their own policies. These settings are files in the copy and not action inputs, because then a workflow could choose its own rules.

## Create it

1. Create a repository that only your platform team can push to, such as `example-org/ci-guard`.
2. Build the action, which needs Go 1.27 and Node.js 24, and copy these three things into your repository:

   | File | Purpose |
   | --- | --- |
   | `action.yml` | Tells GitHub how to run the action |
   | `dist/` | The programs, which the build makes. The action checks the agent's SHA-256 before it starts it. |
   | `config.json` | Your settings |

   ```console
   $ git clone https://github.com/georgejenkins/ci-guard source
   $ source/scripts/build-dist.sh
   $ cp -r source/action.yml source/dist source/config.json ci-guard/
   ```
3. Set up [a policy server](policy-server.md) or [standalone mode](standalone.md), and change `config.json` as those guides say.
4. If the repository is private, allow your other repositories to use it under **Settings > Actions > General > Access**.

## Use it

Workflows refer to it by the full ID of a commit:

```yaml
steps:
  - uses: example-org/ci-guard@<commit SHA>
  - uses: actions/checkout@v4
```

A job uses the settings in that commit. After you change `config.json`, `settings.yml` or `maximum-policy.yml`, update the commit in every workflow.

## Update it

Check out the commit that you want, run `scripts/build-dist.sh` in it, and copy `action.yml` and `dist/` again. Keep your own `config.json` and policy files. Try the new version in one workflow before you update the others.
