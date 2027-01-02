---
title: Policy and reports
parent: Architecture
nav_order: 3
---

# How a job gets its policy, and where its results go

The policy is in place before the first step runs, and stays the same until the job ends. This is the order with a policy server:

![The guard job gets an identity token from GitHub, and with it a ticket for each job from the policy server. In a job, the action starts the agent with the job's ticket. The agent sends the ticket and a public key to the policy server, which checks with GitHub and answers with the policy. The agent reports every 10 seconds while the steps run. At the end, the action gets the report and writes the summary.](../assets/job-sequence.svg)

1. The workflow's guard job asks GitHub for its identity token, and sends it to the policy server. The server checks the token, reads the workflow file to see which jobs there are, and answers with a ticket for each. GitHub passes them on to the jobs that need the guard job.
2. In each of those, the action starts the agent with the job's ticket.
3. The agent makes a key pair for this job. It sends the ticket and the public key to the policy server.
4. The server finds the run that the ticket is from, and asks GitHub whether the job is running in it. It [chooses the policy](../reference/server.md#how-it-chooses-a-policy), and ties it to the job, the attempt and the key.
5. The agent starts the gateway and gives Tetragon its rules. In enforce mode it also removes root access and puts the filter in front of Docker. Then the first step begins.
6. While the steps run, the agent sends two kinds of reports every 10 seconds: that it still works, and what is new. It signs both with its key.
7. After the last step, the action has the agent send the rest. It then asks for the report and writes the job summary.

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

GitHub signs an identity token for each job that has `id-token: write`. It names the repository, the workflow file and its ref, the event, and a number for this run of the job. Any step of such a job can request a token, for any service. So only the guard job has the permission, because it runs nothing but [identify.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/identify.yml). The server gives tickets to no other workflow.

A ticket stands for what the guard job's token says about the run, and for the ID of one job in the workflow file. GitHub's number for the job comes from the runner. The agent sends it with the ticket, and the server asks GitHub whether that job is in the run and running.

Steps can read tickets, so each works for one job only, or for the copies of one job. The first key that asks for a job keeps it. A step that asks later gets nothing, and can't sign reports, because only the agent has the key. If the step was first, the server refuses the agent, and the job fails. [The security model](../concepts/security-model.md#identity-tokens-and-tickets) has more on this.

If a job has `id-token: write` and gets no ticket, its agent sends the job's own token instead. The token doesn't have the job's ID, so the agent adds that. No step has run yet, so none can claim to be another job.

## What the policy server does with reports

- It keeps events and alerts, where [`ci-guard events`](../reference/cli.md#events) finds them.
- It compares the job with earlier runs of the workflow, and raises an alert for [destinations](../concepts/how-it-works.md#known-destinations) and [programs](../concepts/how-it-works.md#known-programs) that are new.
- It raises [`ticket-reused`](../reference/alerts.md#from-the-policy-server) if anything but a job's agent asks with a ticket.
- It asks GitHub about a job whose agent is silent. If the job is still running, it raises [`agent-silent`](../reference/alerts.md#from-the-policy-server), and can cancel the run.

[Policy server](../reference/server.md) lists its addresses and the data that it keeps.
