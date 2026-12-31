---
title: Examples
nav_order: 4
has_children: true
has_toc: false
---

# Examples

A short example for each feature: the part of the policy, a step of a workflow, and what the job summary then shows.

| To | Example | Complete file |
| --- | --- | --- |
| **See what a job does** | [Monitor your first job](../get-started.md) | [monitor.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/monitor.yml) |
| **Limit the network** | | |
| Allow only known hosts | [Example](network.md#allow-only-known-hosts) | [build.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/build.yml) |
| Allow only some requests to a host | [Example](network.md#allow-only-some-requests) | [release.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/release.yml) |
| Block hosts for every job | [Example](network.md#block-hosts-for-every-job) | [settings.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/settings.yml) |
| Treat branches, tags, pull requests and reusable workflows differently | [Example](network.md#give-each-kind-of-run-its-own-policy) | [pull-request.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/pull-request.yml) |
| Let a repository limit itself further | [Example](network.md#let-a-repository-limit-itself-further) | [ci-policy.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/local/ci-policy.yml) |
| **Limit programs and the kernel** | | |
| List the programs that can run | [Example](programs.md#allow-only-some-programs) | [deploy.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/deploy.yml) |
| Forbid a few programs | [Example](programs.md#forbid-a-few-programs) | |
| Stop programs that hide | [Example](programs.md#stop-programs-that-hide) | |
| Switch off parts of the kernel | [Example](programs.md#switch-off-parts-of-the-kernel) | [deploy.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/deploy.yml) |
| Take away `sudo` | [Example](programs.md#take-away-sudo) | |
| **Protect secrets and files** | | |
| Protect the runner's secrets | [Example](files.md#protect-the-runners-secrets) | |
| Notice who reads tokens | [Example](files.md#notice-who-reads-tokens) | |
| Protect downloaded actions | [Example](files.md#protect-downloaded-actions) | |
| Notice settings that change later steps | [Example](files.md#notice-settings-that-change-later-steps) | |
| Notice changed source files | [Example](files.md#notice-changed-source-files) | [integration.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/integration.yml) |
| **Use Docker** | | |
| Build and push an image | [Example](docker.md#build-and-push-an-image) | [image.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/image.yml) |
| Run containers | [Example](docker.md#run-containers) | [integration.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/integration.yml) |
| Use a job container | [Example](docker.md#use-a-job-container) | |
| **Use alerts and history** | | |
| Stop a job on an alert | [Example](alerts.md#stop-a-job-on-an-alert) | [release.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/central/release.yml) |
| Fail a job on any alert, and keep its report | [Example](alerts.md#fail-a-job-on-any-alert) | [enforce.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/enforce.yml) |
| Notice new destinations and programs | [Example](alerts.md#notice-what-is-new) | |
| Search what jobs did | [Example](alerts.md#search-what-jobs-did) | |
| Send events to a SIEM | [Example](alerts.md#send-events-to-a-siem) | [export.sh](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/export.sh) |
| **Run it for others** | | |
| Run the policy server | [Guide](../guides/policy-server.md) | [compose.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/compose.yml) |
| Work without a server | [Guide](../guides/standalone.md) | [maximum-policy.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/standalone/maximum-policy.yml) |
| Write a policy from earlier runs | [Example](policies.md#write-a-policy-from-earlier-runs) | |
| Check policies before they are used | [Example](policies.md#check-policies-before-they-are-used) | [check-policies.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/workflows/check-policies.yml) |
| See what a job would get | [Example](policies.md#see-what-a-job-would-get) | |
| Notice jobs that skip ci-guard | [Example](policies.md#notice-jobs-that-skip-ci-guard) | [compose.yml](https://github.com/georgejenkins/ci-guard/blob/HEAD/examples/server/compose.yml) |
| Add GitHub's own firewall | [Guide](../guides/github-firewall.md) | |

Names such as `example-org` and the numbers stand for your own. Unless an example says otherwise, its policy is in enforce mode. In monitor mode the same things happen, but nothing is blocked.

Each step that is followed by a table runs on a hosted runner when ci-guard is tested, and the test checks that the job summary has these rows.
