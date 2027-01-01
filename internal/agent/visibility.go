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
	if id := containerOf(installer); id != "" {
		job, err := newDocker(daemonSocket, nil).settings(ctx, id)
		if err != nil {
			return fmt.Errorf("finding the job's container: %w", err)
		}
		if err := writeCertificates(c.Authority.Certificate); err != nil {
			return err
		}
		if err := mountInto(job.pid, []share{{source: certificatesDir, target: docker.CertificatesDir}}); err != nil {
			return fmt.Errorf("adding the certificate to the job's container: %w", err)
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
