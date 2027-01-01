package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/docker"
	"github.com/georgejenkins/ci-guard/internal/gateway"
)

// readRequests prepares the gateway to read the steps' encrypted requests in
// monitor mode. It makes their programs accept the gateway's certificates.
func (a *agent) readRequests(ctx context.Context, c *gateway.Config, installer int) error {
	if a.runner == nil {
		return errors.New("the process that runs the job is unknown")
	}
	var err error
	if c.Authority, err = gateway.NewAuthority(c); err != nil {
		return err
	}
	env, err := trust(ctx, c.Authority.Certificate)
	if err != nil {
		return err
	}
	steps := a.runner.worker
	if containerOf(installer) != "" {
		job, err := newDocker(daemonSocket, nil).jobContainer(ctx, installer)
		if err != nil {
			return fmt.Errorf("finding the job's container: %w", err)
		}
		if err := writeCertificates(c.Authority.Certificate); err != nil {
			return err
		}
		if err := mountInto(job.pid, []share{{source: certificatesDir, target: docker.CertificatesDir}}); err != nil {
			return fmt.Errorf("adding the certificate to the job's container: %w", err)
		}
		if err := trustIn(fmt.Sprintf("/proc/%d/root", job.pid), c.Authority.Certificate); err != nil {
			return fmt.Errorf("adding the certificate to those of the job's container: %w", err)
		}
		steps, c.Addresses, env = job.pid, job.addresses, containerEnv()
	}
	if c.Cgroup, err = cgroupOf("/proc", "/sys/fs/cgroup", steps); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.health.Env = env
	return nil
}

// systemBundles are where images keep the certificates that programs trust.
var systemBundles = []string{"etc/ssl/certs/ca-certificates.crt", "etc/pki/tls/certs/ca-bundle.crt"}

// trustIn adds a certificate to those that a container's programs trust. Some
// of them ignore the variables that lead to others.
func trustIn(root, certificate string) error {
	dir, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	for _, name := range systemBundles {
		// An image's links must not lead out of the container.
		fd, err := unix.Openat2(dir, name, &unix.OpenHow{Flags: unix.O_WRONLY | unix.O_APPEND | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS})
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			continue
		} else if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		f := os.NewFile(uintptr(fd), name)
		info, err := f.Stat()
		if err == nil && info.Mode().IsRegular() {
			_, err = f.WriteString("\n" + certificate)
		}
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	return nil
}

// cgroupOf returns the kernel's number for the control group of a process.
func cgroupOf(proc, root string, pid int) (uint64, error) {
	data, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(data)) {
		if path, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			info, err := os.Stat(filepath.Join(root, path))
			if err != nil {
				return 0, err
			}
			return info.Sys().(*syscall.Stat_t).Ino, nil
		}
	}
	return 0, errors.New("the VM doesn't use the current version of control groups")
}
