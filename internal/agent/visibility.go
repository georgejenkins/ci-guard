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
// monitor mode. It makes their programs accept the gateway's certificates, and
// returns what finds out whether Java does.
func (a *agent) readRequests(ctx context.Context, c *gateway.Config, installer int) (*javaTrust, error) {
	if a.runner == nil {
		return nil, errors.New("the process that runs the job is unknown")
	}
	var err error
	if c.Authority, err = gateway.NewAuthority(c); err != nil {
		return nil, err
	}
	env, err := trust(ctx, c.Authority.Certificate)
	if err != nil {
		return nil, err
	}
	steps := a.runner.worker
	if containerOf(installer) != "" {
		job, err := newDocker(daemonSocket, nil).jobContainer(ctx, installer)
		if err != nil {
			return nil, fmt.Errorf("finding the job's container: %w", err)
		}
		if err := writeCertificates(c.Authority.Certificate); err != nil {
			return nil, err
		}
		if err := mountInto(job.pid, []share{{source: certificatesDir, target: docker.CertificatesDir}}); err != nil {
			return nil, fmt.Errorf("adding the certificate to the job's container: %w", err)
		}
		if err := trustIn(fmt.Sprintf("/proc/%d/root", job.pid), c.Authority.Certificate); err != nil {
			return nil, fmt.Errorf("adding the certificate to those of the job's container: %w", err)
		}
		steps, c.Addresses, env = job.pid, job.addresses, containerEnv()
	}
	var group string
	if group, c.Cgroup, err = cgroupOf("/proc", "/sys/fs/cgroup", steps); err != nil {
		return nil, err
	}
	java, err := newJavaTrust("/proc", steps, group, c.Authority.Certificate)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.health.Env = env
	return java, nil
}

// systemBundles are where images keep the certificates that programs trust.
var systemBundles = []string{"etc/ssl/certs/ca-certificates.crt", "etc/pki/tls/certs/ca-bundle.crt"}

// trustIn adds a certificate to those that a container's programs trust. Some
// of them ignore the variables that lead to others.
func trustIn(root, certificate string) error {
	for _, name := range systemBundles {
		f, err := openIn(root, name, unix.O_WRONLY|unix.O_APPEND|unix.O_NONBLOCK)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			continue
		} else if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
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

// cgroupOf returns the folder of a process's control group, and the kernel's
// number for it.
func cgroupOf(proc, root string, pid int) (folder string, number uint64, err error) {
	data, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return "", 0, err
	}
	for line := range strings.Lines(string(data)) {
		if path, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			folder = filepath.Join(root, path)
			info, err := os.Stat(folder)
			if err != nil {
				return "", 0, err
			}
			return folder, info.Sys().(*syscall.Stat_t).Ino, nil
		}
	}
	return "", 0, errors.New("the VM doesn't use the current version of control groups")
}
