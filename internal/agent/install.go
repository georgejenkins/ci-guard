package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/georgejenkins/musical-spork/internal/tetragon"
)

const unit = "ci-guard-agent"

// Install sets up the agent and Tetragon on this VM, starts them as a system
// service, and waits until they are healthy. root is the VM's root folder,
// which is not "/" when a helper container does this.
func Install(ctx context.Context, root string, id *Identity) (*Health, error) {
	if root != "/" {
		if err := errors.Join(syscall.Chroot(root), os.Chdir("/")); err != nil {
			return nil, fmt.Errorf("entering the VM's files: %w", err)
		}
	}
	os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	if err := checkVM(); err != nil {
		return nil, err
	}
	// The action may be used twice in a job. The first agent stays.
	if h, err := GetHealth(ctx); err == nil {
		return h, nil
	}
	if err := os.MkdirAll(Dir, 0o755); err != nil {
		return nil, err
	}
	bin := filepath.Join(Dir, unit)
	if err := copySelf(bin); err != nil {
		return nil, err
	}
	if err := tetragon.Install(ctx, runtime.GOARCH, filepath.Join(Dir, "tetragon")); err != nil {
		return nil, err
	}
	if id != nil {
		if err := writeIdentity(id); err != nil {
			return nil, err
		}
		defer os.Remove(identityFile)
	}
	// A system service isn't a child of this step, so the runner doesn't kill
	// it when the step ends.
	out, err := exec.CommandContext(ctx, "systemd-run", "--unit="+unit, "--collect",
		"--description=ci-guard agent", "--property=KillMode=mixed",
		// Runs even if the agent is killed.
		"--property=ExecStopPost="+bin+" cleanup",
		bin, "run").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("starting the service: %w: %s", err, bytes.TrimSpace(out))
	}
	for {
		h, err := GetHealth(ctx)
		if err == nil {
			return h, nil
		}
		state, _ := exec.CommandContext(ctx, "systemctl", "is-active", unit).Output()
		if s := strings.TrimSpace(string(state)); s != "active" && s != "activating" {
			return nil, fmt.Errorf("the agent stopped during startup:\n%s", lastLogs())
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("the agent didn't start in time:\n%s", lastLogs())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func checkVM() error {
	switch {
	case os.Geteuid() != 0:
		return errors.New("installing needs root")
	case runtime.GOOS != "linux":
		return errors.New("only Linux runners are supported")
	case !tetragon.Supported(runtime.GOARCH):
		return fmt.Errorf("%s runners aren't supported yet", runtime.GOARCH)
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return errors.New("this runner's kernel has no type information (BTF), which Tetragon needs")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("this runner doesn't use systemd; container-based runners such as ubuntu-slim aren't supported")
	}
	return nil
}

func copySelf(dst string) error {
	src, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer src.Close()
	// Replace rather than overwrite, in case an old copy is running.
	tmp, err := os.CreateTemp(filepath.Dir(dst), "agent-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		return err
	}
	if err := errors.Join(tmp.Chmod(0o755), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func lastLogs() string {
	out, err := exec.Command("journalctl", "--unit="+unit, "--no-pager", "--output=cat", "--lines=5").Output()
	if err != nil {
		return err.Error()
	}
	return strings.TrimSpace(string(out)) + "\nFor more, run: sudo journalctl -u " + unit
}

// GetHealth asks a running agent for its health.
func GetHealth(ctx context.Context) (*Health, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var b bytes.Buffer
	if err := Get(ctx, "/health", &b); err != nil {
		return nil, err
	}
	var h Health
	if err := json.Unmarshal(b.Bytes(), &h); err != nil {
		return nil, err
	}
	return &h, nil
}

// Get copies one resource from a running agent to w.
func Get(ctx context.Context, resource string, w io.Writer) error {
	client := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", Socket)
		},
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://agent"+resource, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("the agent returned %s", res.Status)
	}
	_, err = io.Copy(w, res.Body)
	return err
}
