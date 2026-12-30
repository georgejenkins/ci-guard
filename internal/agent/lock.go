package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/georgejenkins/musical-spork/internal/builder"
	"github.com/georgejenkins/musical-spork/internal/docker"
	"github.com/georgejenkins/musical-spork/internal/gateway"
	"github.com/georgejenkins/musical-spork/internal/lockdown"
	"github.com/georgejenkins/musical-spork/internal/policy"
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
	var errs []error
	if a.hasDocker {
		// The runner started these before the agent, without any limits.
		names, err := newDocker(daemonSocket, nil).running(startCtx)
		if err != nil {
			errs = append(errs, fmt.Errorf("listing the running containers: %w", err))
		} else if len(names) > 0 {
			errs = append(errs, fmt.Errorf("this job started containers (%s), but its policy says docker: %s. Set docker: restricted in the central policy. This version then runs the job in monitor mode", join(names, 3), p.Docker))
		}
	}
	// Fast Open sends data without the call that the monitor watches.
	errs = append(errs, os.WriteFile("/proc/sys/net/ipv4/tcp_fastopen", []byte("0"), 0))
	env, err := trust(startCtx, c.Authority.Certificate)
	errs = append(errs, err)
	if a.hasDocker {
		if err := a.limitDocker(ctx, startCtx, p); err != nil {
			errs = append(errs, fmt.Errorf("limiting Docker: %w", err))
		}
	}
	if !p.Sudo {
		if err := lockdown.Apply(startCtx, user); err != nil {
			errs = append(errs, fmt.Errorf("removing root access: %w", err))
		}
		errs = append(errs, lockdown.Check(startCtx, filepath.Join(Dir, agentUnit), user, installer))
	}
	if c.Interface != "" {
		if err := startBuilder(startCtx, user, p.BuildProxy); err != nil {
			errs = append(errs, fmt.Errorf("preparing BuildKit: %w", err))
		} else if env != nil {
			env["BUILDX_BUILDER"] = builderName
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.health.Env = env
	if !p.Sudo {
		a.health.Path = []string{filepath.Join(lockdown.NPMPrefix(user.Home), "bin")}
	}
	return errors.Join(errs...)
}

const (
	builderUnit   = "ci-guard-buildkit"
	builderDir    = "/var/lib/ci-guard/buildkit"
	builderSocket = RunDir + "/buildkit.sock"
	builderName   = "ci-guard" // for docker buildx
)

// startBuilder prepares image builds without root. BuildKit itself starts when
// the first build connects, because most jobs don't build images.
func startBuilder(ctx context.Context, user lockdown.User, proxy bool) error {
	// This contacts the builder, and would start it if its socket existed. It
	// writes to the home folder of the job's user, so it runs as that user.
	cmd := exec.CommandContext(ctx, "docker", "buildx", "create", "--name="+builderName, "--driver=remote", "--driver-opt=default-load=true", "unix://"+builderSocket)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + user.Home}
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

func join(list []string, most int) string {
	var b bytes.Buffer
	for i, s := range list {
		if i == most {
			fmt.Fprintf(&b, " and %d more", len(list)-most)
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(s)
	}
	return b.String()
}

// limitDocker puts a filter in front of Docker, or takes it away.
func (a *agent) limitDocker(ctx, startCtx context.Context, p *policy.Effective) error {
	info, err := os.Stat(dockerSocket)
	if err != nil {
		return err
	}
	// The daemon trusts what the system trusted when it started. It has no
	// containers that a restart could stop.
	if limitsRegistries(p) {
		if out, err := exec.CommandContext(startCtx, "systemctl", "restart", "docker.service").CombinedOutput(); err != nil {
			return fmt.Errorf("restarting it: %w: %s", err, bytes.TrimSpace(out))
		}
		if _, err := linkDocker(); err != nil {
			return err
		}
	}
	if err := os.Remove(dockerSocket); err != nil {
		return err
	}
	if p.Docker == policy.DockerNone {
		return nil
	}
	l, err := net.Listen("unix", dockerSocket)
	if err != nil {
		return err
	}
	if err := errors.Join(os.Chown(dockerSocket, 0, int(gidOf(info))), os.Chmod(dockerSocket, 0o660)); err != nil {
		return err
	}
	go func() {
		err := docker.Serve(ctx, l, daemonSocket, func(method, path string) {
			fmt.Fprintf(a.log, "docker: refused %s %q\n", method, path)
		})
		if err != nil {
			a.problem("The filter in front of Docker stopped, so Docker can't be used.")
			fmt.Fprintln(a.log, "docker:", err)
		}
	}()
	return nil
}

// limitsRegistries reports whether the policy limits hosts other than GitHub's.
// Their traffic is decrypted, and image registries may be among them.
func limitsRegistries(p *policy.Effective) bool {
	return slices.ContainsFunc(p.HTTPS, func(r policy.HTTPSRule) bool { return r.Host != "github.com" && r.Host != "api.github.com" })
}

// running returns the names of the containers that are running.
func (d *dockerClient) running(ctx context.Context) ([]string, error) {
	res, err := d.get(ctx, "/containers/json", url.Values{})
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var list []struct{ Names []string }
	if err := json.NewDecoder(res.Body).Decode(&list); err != nil {
		return nil, err
	}
	var names []string
	for _, c := range list {
		name := "unnamed"
		if len(c.Names) > 0 {
			name = c.Names[0]
		}
		names = append(names, name)
	}
	return names, nil
}
