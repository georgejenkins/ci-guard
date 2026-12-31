---
title: Use it without a server
parent: Guides
nav_order: 6
---

# Use it without a server

In standalone mode, each repository's own policy applies, up to a maximum policy that you choose. There is no event history, no alert for new destinations or programs, and nothing outside the VM notices a job that runs without ci-guard.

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

## Add a policy to a repository

Each repository puts its rules in `.github/ci-policy.yml` on its default branch, as in [Tighten a repository's own rules](repository-policy.md). The job needs this permission:

```yaml
permissions:
  contents: read
```

Every field works as it does with a server, [lists of programs](../reference/policy-file.md#programs) included. What the maximum policy doesn't allow, no repository can.

A repository without the file gets the [strict default](../reference/policy-file.md#the-strict-default). It stays in monitor mode until the date in `enforce_unlisted_from`.

To see what a repository's jobs get, run:

```console
$ ci-guard explain --maximum maximum-policy.yml --repository example-org/api \
    --local .github/ci-policy.yml
```
