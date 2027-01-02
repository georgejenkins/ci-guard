---
title: Examples
nav_order: 6
has_children: true
has_toc: false
---

# Examples

A short example for each feature: the part of the policy, a step of a workflow, and what the job summary then shows. For complete workflows and policies for tools such as npm or Terraform, see [Recipes](../recipes/index.md).

## See what a job does

| Example | Complete file |
| --- | --- |
| [Monitor a job](../get-started.md) | [monitor.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/monitor.yml) |
| [See what a job requests](network.md#see-what-a-job-requests) | [ci-policy-monitor.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/local/ci-policy-monitor.yml) |

## Limit the network

| Example | Complete file |
| --- | --- |
| [Allow only known hosts](network.md#allow-only-known-hosts) | [build.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/build.yml) |
| [Allow only some requests to a host](network.md#allow-only-some-requests) | [release.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/release.yml) |
| [Block hosts for every job](network.md#block-hosts-for-every-job) | [settings.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/settings.yml) |
| [Treat branches, tags, pull requests and reusable workflows differently](network.md#give-each-kind-of-run-its-own-policy) | [pull-request.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/pull-request.yml) |
| [Give each job its own rules](network.md#give-each-job-its-own-rules) | [ci-policy-with-jobs.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/local/ci-policy-with-jobs.yml) |
| [Let a repository limit itself further](network.md#let-a-repository-limit-itself-further) | [ci-policy.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/local/ci-policy.yml) |

## Limit programs and the kernel

| Example | Complete file |
| --- | --- |
| [List the programs that can run](programs.md#allow-only-some-programs) | [deploy.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/deploy.yml) |
| [Forbid a few programs](programs.md#forbid-a-few-programs) | |
| [Stop programs that hide](programs.md#stop-programs-that-hide) | |
| [Switch off parts of the kernel](programs.md#switch-off-parts-of-the-kernel) | [deploy.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/deploy.yml) |
| [Take away `sudo`](programs.md#take-away-sudo) | |

## Protect secrets and files

| Example | Complete file |
| --- | --- |
| [Protect the runner's secrets](files.md#protect-the-runners-secrets) | |
| [Notice who reads tokens](files.md#notice-who-reads-tokens) | |
| [Watch your own token files](files.md#watch-your-own-token-files) | [settings.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/settings.yml) |
| [Protect downloaded actions](files.md#protect-downloaded-actions) | |
| [Notice settings that change later steps](files.md#notice-settings-that-change-later-steps) | [settings.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/settings.yml) |
| [Notice changed source files](files.md#notice-changed-source-files) | [integration.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/integration.yml) |

## Use Docker

| Example | Complete file |
| --- | --- |
| [Build and push an image](docker.md#build-and-push-an-image) | [image.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/image.yml) |
| [Run containers](docker.md#run-containers) | [integration.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/integration.yml) |
| [Use a job container](docker.md#use-a-job-container) | |

## Use alerts and history

| Example | Complete file |
| --- | --- |
| [Stop a job on an alert](alerts.md#stop-a-job-on-an-alert) | [release.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/release.yml) |
| [Fail a job on any alert, and keep its report](alerts.md#fail-a-job-on-any-alert) | [enforce.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/enforce.yml) |
| [Expect an alert](alerts.md#expect-an-alert) | [settings.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/settings.yml) |
| [Notice new destinations and programs](alerts.md#notice-what-is-new) | |
| [Search what jobs did](alerts.md#search-what-jobs-did) | |
| [Send events to a SIEM](alerts.md#send-events-to-a-siem) | [export.sh](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/export.sh) |

## Run it for others

| Example | Complete file |
| --- | --- |
| [Run the policy server](../guides/policy-server.md) | [compose.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/compose.yml) |
| [Give each job a ticket](../guides/policy-server.md#5-add-a-guard-job-to-each-workflow) | [identify.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/identify.yml), [enforce.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/enforce.yml) |
| [Set a maximum without a server](../guides/standalone.md) | [maximum-policy.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/standalone/maximum-policy.yml) |
| [Write a policy from earlier runs](policies.md#write-a-policy-from-earlier-runs) | |
| [Check policies before they are used](policies.md#check-policies-before-they-are-used) | [check-policies.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/check-policies.yml) |
| [See what a job would get](policies.md#see-what-a-job-would-get) | |
| [Notice jobs that skip ci-guard](policies.md#notice-jobs-that-skip-ci-guard) | [compose.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/compose.yml) |
| [Add GitHub's own firewall](../guides/github-firewall.md) | |

## About the examples

- Names such as `example-org` and the numbers stand for your own.
- Unless an example says otherwise, its policy is in enforce mode. In monitor mode the alerts are the same, but nothing is blocked.
