package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/georgejenkins/musical-spork/internal/builder"
	"github.com/georgejenkins/musical-spork/internal/gateway"
	"github.com/georgejenkins/musical-spork/internal/lockdown"
)

const (
	// privateDir is for root only.
	privateDir = RunDir + "/private"
	// daemonSocket always leads to Docker itself. The job's own path to it can
	// lead to a filter.
	daemonSocket = privateDir + "/docker.sock"
	dockerSocket = "/run/docker.sock"

	certificateFile = "/usr/local/share/ca-certificates/ci-guard.crt"
	bundleFile      = "/etc/ssl/certs/ca-certificates.crt"
)

// linkDocker gives the agent its own path to Docker's socket. It reports
// whether this VM has Docker.
func linkDocker() (bool, error) {
	if err := os.MkdirAll(privateDir, 0o700); err != nil {
		return false, err
	}
	os.Remove(daemonSocket)
	switch err := os.Link(dockerSocket, daemonSocket); {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return err == nil, err
	}
}

// trust makes the job's programs accept the gateway's certificates. It returns
// the variables that some of them need for that.
func trust(ctx context.Context, certificate string) (map[string]string, error) {
	if err := os.MkdirAll(filepath.Dir(certificateFile), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(certificateFile, []byte(certificate), 0o644); err != nil {
		return nil, err
	}
	if out, err := exec.CommandContext(ctx, "update-ca-certificates").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("adding the gateway's certificate: %w: %s", err, bytes.TrimSpace(out))
	}
	bundle, err := os.ReadFile(bundleFile)
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(bundle, bytes.TrimSpace([]byte(certificate))) {
		return nil, fmt.Errorf("the gateway's certificate is missing from %s", bundleFile)
	}
	return map[string]string{
		"NODE_EXTRA_CA_CERTS": certificateFile, // Node.js has its own list
		"REQUESTS_CA_BUNDLE":  bundleFile,      // so has Python's requests
		"SSL_CERT_FILE":       bundleFile,      // for programs with their own OpenSSL
	}, nil
}

// lock keeps the job's steps from switching the rules off. If one part fails,
// it still does the others.
// What it leaves running stops with ctx.
func (a *agent) lock(ctx, startCtx context.Context, c *gateway.Config, installer int) error {
	p := c.Policy
	if a.runner == nil {
		return errors.New("the job's user is unknown, so it may still have root access")
	}
	user, err := lockdown.UserOf("/proc", a.runner.worker)
	if err != nil {
		return err
	}
	// A job with container: runs its steps in a container, and so does the
	// action.
	inContainer := containerOf(installer) != ""
	var errs []error
	// Fast Open sends data without the call that the monitor watches.
	errs = append(errs, os.WriteFile("/proc/sys/net/ipv4/tcp_fastopen", []byte("0"), 0))
	env, err := trust(startCtx, c.Authority.Certificate)
	errs = append(errs, err, writeCertificates(c.Authority.Certificate))
	var containers []runningContainer
	if a.hasDocker {
		if containers, err = a.limitDocker(ctx, startCtx, p, user, env, installer); err != nil {
			errs = append(errs, fmt.Errorf("limiting Docker: %w", err))
		}
	}
	if !p.Sudo {
		if err := lockdown.Apply(startCtx, user); err != nil {
			errs = append(errs, fmt.Errorf("removing root access: %w", err))
		}
		errs = append(errs, lockdown.Check(startCtx, filepath.Join(Dir, agentUnit), user, installer))
	}
	if inContainer {
		env = containerEnv()
	}
	builds := c.Interface != ""
	if builds {
		if err := startBuilder(startCtx, user, p.BuildProxy, inContainer); err != nil {
			errs = append(errs, fmt.Errorf("preparing BuildKit: %w", err))
			builds = false
		} else if env != nil {
			env["BUILDX_BUILDER"] = builderName
			if inContainer {
				env["BUILDX_CONFIG"] = builderConfig
			}
		}
	}
	errs = append(errs, a.shareWith(ctx, containers, builds))
	a.mu.Lock()
	defer a.mu.Unlock()
	a.health.Env = env
	if !p.Sudo && !inContainer {
		a.health.Path = []string{filepath.Join(lockdown.NPMPrefix(user.Home), "bin")}
	}
	return errors.Join(errs...)
}

const (
	builderUnit   = "ci-guard-buildkit"
	builderDir    = "/var/lib/ci-guard/buildkit"
	builderSocket = RunDir + "/buildkit.sock"
	builderName   = "ci-guard" // for docker buildx
	// builderConfig describes the builder to steps in containers.
	builderConfig = RunDir + "/buildx"
)

// startBuilder prepares image builds without root. BuildKit itself starts when
// the first build connects, because most jobs don't build images.
func startBuilder(ctx context.Context, user lockdown.User, proxy, inContainer bool) error {
	// This contacts the builder, and would start it if its socket existed. It
	// writes to the home folder of the job's user, so it runs as that user.
	cmd := exec.CommandContext(ctx, "docker", "buildx", "create", "--name="+builderName, "--driver=remote", "--driver-opt=default-load=true", "unix://"+builderSocket)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + user.Home}
	if inContainer {
		if err := errors.Join(os.MkdirAll(builderConfig, 0o755), os.Chown(builderConfig, int(user.UID), int(user.GID))); err != nil {
			return err
		}
		cmd.Env = append(cmd.Env, "BUILDX_CONFIG="+builderConfig)
	}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: &syscall.Credential{Uid: user.UID, Gid: user.GID, Groups: user.Groups}}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("docker buildx create: %w: %s", err, bytes.TrimSpace(out))
	}
	args := []string{
		"--unit=" + builderUnit, "--collect", "--description=ci-guard image builder",
		"--socket-property=ListenStream=" + builderSocket, "--socket-property=SocketMode=0666", "--property=KillMode=mixed", "--property=OOMPolicy=continue",
		filepath.Join(Dir, agentUnit), "builder",
	}
	if proxy {
		args = append(args, builder.ProxyOption)
	}
	out, err := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("starting its socket: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// RunBuilder is the image builder's own process.
func RunBuilder(ctx context.Context, proxy bool) error {
	return builder.Run(ctx, builderDir, bundleFile, proxy)
}

// RunBuilderInside is the first process that has the image builder's limits.
func RunBuilderInside(ctx context.Context, proxy bool) error {
	return builder.Inside(ctx, builderDir, proxy)
}
