---
title: Policy and reports
parent: Architecture
nav_order: 3
---

# How a job gets its policy, and where its results go

The policy is in place before the first step runs, and stays the same until the job ends. This is the order with a policy server:

![The action gets an identity token and starts the agent. The agent sends the token and a public key to the policy server, which checks with GitHub and answers with the policy. The agent reports every 10 seconds while the steps run. At the end, the action gets the report and writes the summary.](../assets/job-sequence.svg)

1. The action asks GitHub for the job's identity token, and starts the agent with it.
2. The agent makes a key pair for this job. It sends the token and the public key to the policy server.
3. The server checks the token's signature, and asks GitHub whether the job is running. It [chooses the policy](../reference/server.md#how-it-chooses-a-policy), and ties it to the job, the attempt and the key.
4. The agent starts the gateway and gives Tetragon its rules. In enforce mode it also removes root access and puts the filter in front of Docker. Then the first step begins.
5. While the steps run, the agent sends two kinds of reports every 10 seconds: that it still works, and what is new. It signs both with its key.
6. After the last step, the action has the agent send the rest. It then asks for the report and writes the job summary.

## Without a policy server

The agent reads `.github/ci-policy.yml` from the repository's default branch, through GitHub's API. It doesn't use the files that the job checks out, so a pull request can't change the rules of its own run. The results are in the job summary only.

## Where the rules come from

| Setup | Source of the policy | Who applies it |
| --- | --- | --- |
| A policy in the repository | `.github/ci-policy.yml` on the default branch | Agent |
| With a policy server | The policy repository, tightened by the repository's own file | Policy server. The agent gets the result. |
| Standalone | The repository's own file, up to the maximum in your copy of the action | Agent |

[How a repository's policy is merged](../reference/policy-file.md#how-a-repositorys-policy-is-merged) has the rules for two policies.

## How a job proves which one it is

GitHub signs an identity token for each job that has `id-token: write`. It names the repository, the workflow file and its ref, the event, and a number for this run of the job. It doesn't have the job's ID in the workflow file, so the agent adds that. No step has run yet, so none can claim to be another job.

Any step can request the same token. A step that asks the server for a policy gets the one that is already in place, and can't sign reports, because only the agent has the key.

## What the policy server does with reports

- It keeps events and alerts, where [`ci-guard events`](../reference/cli.md#events) finds them.
- It compares the job with earlier runs of the workflow, and raises an alert for [destinations](../concepts/how-it-works.md#known-destinations) and [programs](../concepts/how-it-works.md#known-programs) that are new.
- It asks GitHub about a job whose agent is silent. If the job is still running, it raises [`agent-silent`](../reference/alerts.md#from-the-policy-server), and can cancel the run.

[Policy server](../reference/server.md) lists its addresses and the data that it keeps.
