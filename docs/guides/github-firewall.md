---
title: Add GitHub's own firewall
parent: Guides
nav_order: 8
---

# Add GitHub's own firewall

GitHub has a [firewall outside the VM](https://github.com/github-early-access/actions-native-egress-firewall), in technical preview, for jobs with `runs-on: ubuntu-24.04-firewall`. It holds even if a step becomes root, so it adds a second layer for jobs with valuable secrets.

{: .warning }
> ci-guard hasn't been tried on such a runner. The steps below come from GitHub's documentation. Try them on a workflow that doesn't matter first.

GitHub reads the rules from the branch that is being run, so a pull request can change them. ci-guard checks them against the policy.

1. Generate the rules from the policy, and commit them to the repository:

   ```console
   $ ci-guard firewall --policies policies --repository example-org/api --repository-id 456789 \
       --workflow-ref example-org/api/.github/workflows/build.yml@refs/heads/main \
       --server https://ci-guard.example.com > .github/egress-firewall.yaml
   ```
2. Add `"github_firewall": true` to `config.json` in [your copy of the action](your-copy.md). Jobs in enforce mode then fail if the rules are missing, aren't enforced, or allow a host that the policy doesn't.
3. Set `runs-on: ubuntu-24.04-firewall` in the workflow.

Keep in mind:

- There is one file for each repository, so all of its workflows need the same hosts.
- The rules have no wildcards. `ci-guard firewall` lists what it had to leave out.
- The action can't tell which runner a job uses. Check `runs-on` in review.
- Generate the file again after each change to the policy.
