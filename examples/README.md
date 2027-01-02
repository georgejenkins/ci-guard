# Examples

Complete files to copy. `example-org`, `example.com` and the numbers stand for your own. The [documentation](https://georgejenkins.github.io/ci-guard/examples/) explains each feature with a short example and shows what comes of it. For tools such as npm, Maven or Terraform, copy from its [recipes](https://georgejenkins.github.io/ci-guard/recipes/).

Workflows with `example-org/ci-guard` are for a [policy server](https://georgejenkins.github.io/ci-guard/guides/policy-server.html). Each has a [guard job](https://georgejenkins.github.io/ci-guard/guides/policy-server.html#5-add-a-guard-job-to-each-workflow), which gets a ticket for the other jobs.

| File | Shows |
| --- | --- |
| **Workflows** | |
| [workflows/monitor.yml](workflows/monitor.yml) | Monitoring a job, without a policy |
| [workflows/enforce.yml](workflows/enforce.yml) | A guard job, and a job that gets its policy with a ticket, keeps its report and fails if there was an alert |
| [workflows/image.yml](workflows/image.yml) | Building an image and pushing it |
| [workflows/integration.yml](workflows/integration.yml) | A service container and Docker Compose |
| [workflows/check-policies.yml](workflows/check-policies.yml) | Checking the central policies in their own repository |
| [workflows/check-ci-policy.yml](workflows/check-ci-policy.yml) | Checking a repository's own policy in a pull request |
| **Central policies** | |
| [central/build.yml](central/build.yml) | Allowed hosts, and requests by method and path |
| [central/pull-request.yml](central/pull-request.yml) | Less for pull requests |
| [central/release.yml](central/release.yml) | Tags, a reusable workflow, and stopping a job on an alert |
| [central/deploy.yml](central/deploy.yml) | A list of programs, and parts of the kernel switched off |
| [central/image.yml](central/image.yml) | Hosts for image builds, and `RUN` steps that reach decrypted hosts |
| [central/integration.yml](central/integration.yml) | Containers, and alerts about changed source files |
| [central/settings.yml](central/settings.yml) | A blocklist for every job, and the strict default |
| **Other policies** | |
| [local/ci-policy-with-jobs.yml](local/ci-policy-with-jobs.yml) | A repository's own policy without a server, with rules for single jobs |
| [local/ci-policy-monitor.yml](local/ci-policy-monitor.yml) | A repository's own policy that blocks nothing and shows the method and path of each request |
| [local/ci-policy.yml](local/ci-policy.yml) | A repository that limits itself further than the platform team does |
| [standalone/maximum-policy.yml](standalone/maximum-policy.yml) | The most that a repository can allow itself without a server |
| **Policy server** | |
| [server/compose.yml](server/compose.yml), [server/Caddyfile](server/Caddyfile) | The server behind a proxy that adds HTTPS |
| [server/identify.yml](server/identify.yml) | What the guard job of each workflow calls, so that no other job needs `id-token: write` |
| [server/export.sh](server/export.sh) | Sending events to a SIEM |

`ci-guard validate` checks the policies:

```console
$ ci-guard validate --central central/*.yml
$ ci-guard validate local/*.yml
$ ci-guard validate --maximum standalone/maximum-policy.yml
```
