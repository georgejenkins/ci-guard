---
title: Build images and run containers
parent: Guides
nav_order: 5
---

# Build images and run containers

In enforce mode, access to Docker depends on `privileges: docker` in the policy. The default allows image builds and nothing else that starts a container.

| Value | What works |
| --- | --- |
| `none` | `docker pull`, `push`, `tag`, `load` and `images` |
| `build` (default) | Also `docker build`, with BuildKit as a normal user |
| `restricted` | Also containers, `docker compose`, service containers and jobs with `container:`, with limits |
| `full` | Everything. A step can then start a container that switches the rules off. |

## Build an image

`docker build` and `docker buildx build` work without changes to the command. In the workflow:

- Remove `docker/setup-buildx-action` and `docker/setup-qemu-action`. They try to start a container of their own.
- Allow the registry that the base image comes from, and the hosts that serve its layers. For Docker Hub:

  ```yaml
  dns:
    - registry-1.docker.io
    - auth.docker.io
    - production.cloudfront.docker.com
    - production.cloudflare.docker.com
    - docker-images-prod.s3.dualstack.us-east-1.amazonaws.com
  ```

  Docker Hub picks one of the last three by where the runner is. A `# syntax=` line in a Dockerfile needs Docker Hub as well.

`RUN` steps in a Dockerfile reach the same hosts as the job, but they don't trust ci-guard's certificate. Requests to hosts that are limited by method or path fail there, and `github.com` is one of those by default:

- Use `ADD https://github.com/...` instead of `RUN git clone` or `RUN curl`.
- Or set `build_proxy: true` in the policy. The job log then shows the URLs that `RUN` steps request, with their query strings.

## Run containers

Set this in the policy. With a policy server, it has to be in the central one, because a repository can't allow it for itself:

```yaml
privileges: { docker: restricted }
```

Containers reach the same names, hosts and paths as steps. They can also reach each other and the VM. What would give a container more access to the VM is refused, such as `--privileged`, `--network host` and most mounts outside the job's folders. The error message names the option. [Enforce mode](../reference/enforce-mode.md#containers) lists all limits.

### Requests to limited hosts

Containers get ci-guard's certificate in `/etc/ci-guard`, and variables such as `SSL_CERT_FILE` that lead to it. A program that ignores those variables, such as one written in Java, fails for hosts that are limited by method or path. Allow such a host under `dns` instead, or add the certificate to the program's own list.

### Service containers

GitHub starts service containers before the first step, so before ci-guard:

- Their traffic is open until ci-guard has started.
- They don't get the certificate.
- A job whose service containers need an option that `restricted` refuses fails at the start.

### Wildcards under `https`

If the job has service containers or runs in a container, its policy can't have a wildcard under `https`. Setup fails, because Docker would have to restart to accept it. List each host by its full name.
