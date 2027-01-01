package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/docker"
	"github.com/georgejenkins/ci-guard/internal/lockdown"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

const (
	// certificatesDir has the certificates that containers accept.
	certificatesDir = RunDir + "/certificates"
	allCertificates = "all.crt"
	ownCertificate  = "ci-guard.crt"

	// stopDelay is how long a container that breaks the rules goes on after
	// setup failed. The action may run inside it, and has to say why first.
	stopDelay = 10 * time.Second
)

// containerEnv are the variables that make programs in a container accept the
// gateway's certificates.
func containerEnv() map[string]string {
	all, own := docker.CertificatesDir+"/"+allCertificates, docker.CertificatesDir+"/"+ownCertificate
	return map[string]string{"SSL_CERT_FILE": all, "REQUESTS_CA_BUNDLE": all, "CURL_CA_BUNDLE": all, "GIT_SSL_CAINFO": all, "NODE_EXTRA_CA_CERTS": own}
}

func writeCertificates(certificate string) error {
	bundle, err := os.ReadFile(bundleFile)
	if err != nil {
		return err
	}
	return errors.Join(
		os.MkdirAll(certificatesDir, 0o755),
		os.WriteFile(filepath.Join(certificatesDir, allCertificates), bundle, 0o644),
		os.WriteFile(filepath.Join(certificatesDir, ownCertificate), []byte(certificate), 0o644),
	)
}

// runningContainer is one that the runner started before the agent.
type runningContainer struct {
	id, name string
	pid      int
	host     container.HostConfig
	sockets  []string // where Docker's socket is inside it
	job      bool     // it is the job's own, where steps run
	// addresses are its own on Docker's networks.
	addresses []netip.Addr
}

// jobWorkspace is where the runner puts its work folder in a job's container.
const jobWorkspace = "/__w"

// running lists the containers that are running, without the one that a process
// is in.
func (d *dockerClient) running(ctx context.Context, except int) (list []runningContainer, err error) {
	res, err := d.get(ctx, "/containers/json", nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var ids []struct{ ID string }
	if err := json.NewDecoder(res.Body).Decode(&ids); err != nil {
		return nil, err
	}
	own := containerOf(except)
	for _, i := range ids {
		if i.ID == own {
			continue
		}
		c, err := d.settings(ctx, i.ID)
		if err != nil {
			return nil, err
		}
		list = append(list, *c)
	}
	return list, nil
}

func (d *dockerClient) settings(ctx context.Context, id string) (*runningContainer, error) {
	res, err := d.get(ctx, "/containers/"+url.PathEscape(id)+"/json", nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var info container.InspectResponse
	if err := json.NewDecoder(res.Body).Decode(&info); err != nil {
		return nil, err
	}
	if info.State == nil || info.HostConfig == nil {
		return nil, fmt.Errorf("Docker didn't describe the container %s", id)
	}
	c := &runningContainer{id: id, name: strings.TrimPrefix(info.Name, "/"), pid: info.State.Pid, host: *info.HostConfig}
	for _, m := range info.Mounts {
		if real, err := filepath.EvalSymlinks(m.Source); err == nil && real == dockerSocket {
			c.sockets = append(c.sockets, m.Destination)
		}
		c.job = c.job || m.Destination == jobWorkspace
	}
	if info.NetworkSettings != nil {
		for _, n := range info.NetworkSettings.Networks {
			for _, a := range []netip.Addr{n.IPAddress, n.GlobalIPv6Address} {
				if a.IsValid() {
					c.addresses = append(c.addresses, a)
				}
			}
		}
	}
	return c, nil
}

// jobContainer returns the one that the job's steps run in. The installer is in
// another, which exists only for the setup.
func (d *dockerClient) jobContainer(ctx context.Context, installer int) (*runningContainer, error) {
	list, err := d.running(ctx, installer)
	if err != nil {
		return nil, err
	}
	for _, c := range list {
		if c.job {
			return &c, nil
		}
	}
	return nil, errors.New("no container has the runner's work folder")
}

func (d *dockerClient) kill(ctx context.Context, id string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker/containers/"+url.PathEscape(id)+"/kill", nil)
	if err != nil {
		return err
	}
	res, err := d.client.Do(req)
	if err != nil {
		return err
	}
	return res.Body.Close()
}

var containerID = regexp.MustCompile(`docker[-/]([0-9a-f]{64})`)

// containerOf returns the ID of the container that a process is in, or nothing.
func containerOf(pid int) string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return ""
	}
	if m := containerID.FindSubmatch(data); m != nil {
		return string(m[1])
	}
	return ""
}

// allowsContainers reports whether a job may start containers.
func allowsContainers(p *policy.Effective) bool {
	return p.Docker == policy.DockerRestricted || p.Docker == policy.DockerFull
}

// limitDocker puts a filter in front of Docker, or takes it away. It returns
// the containers that the runner started before, if they may stay.
func (a *agent) limitDocker(ctx, startCtx context.Context, p *policy.Effective, user lockdown.User, env map[string]string, installer int) (stay []runningContainer, err error) {
	info, err := os.Stat(dockerSocket)
	if err != nil {
		return nil, err
	}
	var errs []error
	before, err := newDocker(daemonSocket, nil).running(startCtx, installer)
	if err != nil {
		errs = append(errs, fmt.Errorf("listing the running containers: %w", err))
	}
	readable := []string{"/usr", "/etc/ssl/certs"}
	if dir := a.runner.tools(); dir != "" {
		readable = append(readable, dir)
	}
	f := &docker.Filter{
		Socket: daemonSocket, Containers: p.Docker == policy.DockerRestricted, Everything: p.Docker == policy.DockerFull,
		Env: containerEnv(), HostEnv: env, Certificates: certificatesDir,
		Pin: (&docker.Pins{
			Dir: filepath.Join(privateDir, "mounts"), UID: user.UID, GID: user.GID,
			Folders: append([]string{user.Home}, lockdown.ToolFolders()...), Temp: "/tmp",
			Readable: readable,
			Sockets:  []string{dockerSocket, Socket},
		}).Pin,
		Blocked: func(method, path string, reason error) {
			fmt.Fprintf(a.log, "docker: refused %s %q: %v\n", method, path, reason)
		},
	}
	f.Prepare()
	for _, c := range before {
		var reason error
		switch p.Docker {
		case policy.DockerFull:
		case policy.DockerRestricted:
			reason = f.CheckContainer(c.host)
		default:
			reason = fmt.Errorf("the policy says docker: %s. A job that runs containers needs docker: restricted in its central policy", p.Docker)
		}
		if reason == nil {
			stay = append(stay, c)
			continue
		}
		errs = append(errs, fmt.Errorf("this job started the container %s, which its policy doesn't allow: %w", c.name, reason))
		a.stopLater(ctx, c)
	}
	if err := trustRegistries(startCtx, p, len(before) == 0 && containerOf(installer) == ""); err != nil {
		errs = append(errs, err)
	}
	if err := os.Remove(dockerSocket); err != nil {
		return nil, errors.Join(append(errs, err)...)
	}
	if p.Docker == policy.DockerNone {
		return stay, errors.Join(errs...)
	}
	l, err := net.Listen("unix", dockerSocket)
	if err != nil {
		return nil, errors.Join(append(errs, err)...)
	}
	errs = append(errs, os.Chown(dockerSocket, 0, int(gidOf(info))), os.Chmod(dockerSocket, 0o660))
	go func() {
		if err := f.Serve(ctx, l); err != nil {
			a.problem("The filter in front of Docker stopped, so Docker can't be used.")
			fmt.Fprintln(a.log, "docker:", err)
		}
	}()
	return stay, errors.Join(errs...)
}

// stopLater ends a container that could switch the rules off.
func (a *agent) stopLater(ctx context.Context, c runningContainer) {
	time.AfterFunc(stopDelay, func() {
		if err := newDocker(daemonSocket, nil).kill(ctx, c.id); err != nil {
			fmt.Fprintf(a.log, "docker: stopping %s: %v\n", c.name, err)
		}
	})
}

// trustRegistries makes Docker accept the gateway's certificates for the hosts
// whose traffic is decrypted. GitHub's are never image registries.
func trustRegistries(ctx context.Context, p *policy.Effective, canRestart bool) error {
	wildcard := false
	for _, r := range p.HTTPS {
		if r.Host == "github.com" || r.Host == "api.github.com" {
			continue
		}
		if strings.HasPrefix(r.Host, "*") {
			wildcard = true
			continue
		}
		// Docker reads this for each request.
		dir := filepath.Join("/etc/docker/certs.d", r.Host)
		data, err := os.ReadFile(certificateFile)
		if err := errors.Join(err, os.MkdirAll(dir, 0o755), os.WriteFile(filepath.Join(dir, ownCertificate), data, 0o644)); err != nil {
			return err
		}
	}
	if !wildcard {
		return nil
	}
	if !canRestart {
		return errors.New("the policy limits a host with a wildcard by method or path. Docker can't accept that while containers are running. List each image registry by its full name")
	}
	// Docker trusts what the system trusted when it started.
	if out, err := exec.CommandContext(ctx, "systemctl", "restart", "docker.service").CombinedOutput(); err != nil {
		return fmt.Errorf("restarting Docker: %w: %s", err, strings.TrimSpace(string(out)))
	}
	_, err := linkDocker()
	return err
}

// share is a file or folder of the VM that a running container gets.
type share struct {
	source, target string
	replace        bool // there is a mount already
}

// shareWith replaces Docker's own socket in containers that the runner started
// with it, as it does for a job's container. It also gives them what the steps
// inside need.
func (a *agent) shareWith(ctx context.Context, list []runningContainer, builds bool) error {
	var errs []error
	for _, c := range list {
		if len(c.sockets) == 0 {
			continue
		}
		shares := []share{{source: certificatesDir, target: docker.CertificatesDir}, {source: Socket, target: Socket}}
		if builds {
			shares = append(shares, share{source: builderSocket, target: builderSocket}, share{source: builderConfig, target: builderConfig})
		}
		for _, s := range c.sockets {
			shares = append(shares, share{source: dockerSocket, target: s, replace: true})
		}
		if err := mountInto(c.pid, shares); err != nil {
			errs = append(errs, fmt.Errorf("replacing Docker's socket in the container %s: %w", c.name, err))
			a.stopLater(ctx, c)
		}
	}
	return errors.Join(errs...)
}

// mountInto mounts files of the VM in the container that a process is in.
func mountInto(pid int, shares []share) error {
	ns, err := os.Open("/proc/" + strconv.Itoa(pid) + "/ns/mnt")
	if err != nil {
		return err
	}
	defer ns.Close()
	trees := make([]int, len(shares))
	for i, s := range shares {
		if trees[i], err = unix.OpenTree(unix.AT_FDCWD, s.source, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC); err != nil {
			return fmt.Errorf("%s: %w", s.source, err)
		}
		defer unix.Close(trees[i])
	}
	done := make(chan error)
	go func() {
		// The thread stays in the container, so it must end with this function.
		runtime.LockOSThread()
		done <- func() error {
			if err := unix.Unshare(unix.CLONE_FS); err != nil {
				return err
			}
			if err := unix.Setns(int(ns.Fd()), unix.CLONE_NEWNS); err != nil {
				return err
			}
			for i, s := range shares {
				// Nothing can be mounted on a file that is deleted by now.
				if s.replace {
					if err := unix.Unmount(s.target, unix.MNT_DETACH); err != nil {
						return fmt.Errorf("removing %s: %w", s.target, err)
					}
				}
				if err := makeTarget(trees[i], s.target); err != nil {
					return err
				}
				if err := unix.MoveMount(trees[i], "", unix.AT_FDCWD, s.target, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
					return fmt.Errorf("%s: %w", s.target, err)
				}
			}
			return nil
		}()
	}()
	return <-done
}

// makeTarget makes sure that there is something to mount at.
func makeTarget(tree int, path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(tree, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		return os.MkdirAll(path, 0o755)
	}
	return errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, nil, 0o600))
}
