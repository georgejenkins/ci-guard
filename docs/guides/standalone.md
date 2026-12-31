---
title: Set a maximum without a server
parent: Guides
nav_order: 6
---

# Set a maximum without a server

[Each repository can have its own policy](repository-policy.md), and nothing limits what it allows. With your own copy of the action, you can: in standalone mode, no repository gets more than a maximum policy that you choose. There is still no event history, no alert for new destinations or programs, and nothing outside the VM notices a job that runs without ci-guard. For those, use a [policy server](policy-server.md).

## Set it up

In [your own copy of the action](your-copy.md):

1. Turn standalone mode on in `config.json`:

   ```json
   {
     "server": "",
     "standalone": true
   }
   ```
2. Add `maximum-policy.yml` beside it. It is the most that any repository can allow itself:

   ```yaml
   version: 1
   mode: monitor
   dns: [registry.npmjs.org, pypi.org, files.pythonhosted.org]
   tetragon: [proxy-only-egress, protect-secrets, hidden-programs, protect-actions]
   privileges: { sudo: false, docker: build }
   ```

   Check it with `ci-guard validate --maximum maximum-policy.yml`.
3. If you want a blocklist, strict rules for repositories without a policy, or [settings for alerts](../reference/policy-file.md#credentials) that every repository shares, add [`settings.yml`](../reference/policy-file.md#settings-for-every-job).
4. Commit the change and use the new commit in your workflows.

## What a repository gets

Each repository puts its rules in [`.github/ci-policy.yml`](repository-policy.md), with [rules for single jobs](repository-policy.md#give-jobs-their-own-rules) if it needs them. What the maximum policy doesn't allow, no job gets. The maximum is the same for all jobs, so it has to allow what the job with the most needs.

A repository without the file gets the [strict default](../reference/policy-file.md#the-strict-default). It stays in monitor mode until the date in `enforce_unlisted_from`.

To see what a repository's jobs get, run:

```console
$ ci-guard explain --maximum maximum-policy.yml --repository example-org/api --job ci.yml/test \
    --local .github/ci-policy.yml
```
