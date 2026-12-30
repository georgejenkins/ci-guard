package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/georgejenkins/musical-spork/internal/policy"
)

func TestMountInto(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("this test needs root; run go test -exec sudo")
	}
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	os.Mkdir(path("folder"), 0o755)
	for name, text := range map[string]string{"new": "new", "folder/x": "x", "old": "old"} {
		if err := os.WriteFile(path(name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// This stands for a container. It has mounts of its own.
	cmd := exec.Command("sh", "-c", `echo real > "$0/socket"; : > "$0/mounted"; mount --bind "$0/socket" "$0/mounted" && rm "$0/socket" && exec sleep 60`, dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS, Unshareflags: syscall.CLONE_NEWNS}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	for i := 0; i < 100; i++ {
		if name, _ := os.ReadFile("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/comm"); string(name) == "sleep\n" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	err := mountInto(cmd.Process.Pid, []share{
		{source: path("new"), target: path("old")}, {source: path("folder"), target: path("a/folder")}, {source: path("new"), target: path("a/b/file")},
		{source: path("new"), target: path("mounted"), replace: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	inside := "/proc/" + strconv.Itoa(cmd.Process.Pid) + "/root"
	for name, want := range map[string]string{"old": "new", "a/folder/x": "x", "a/b/file": "new", "mounted": "new"} {
		if data, err := os.ReadFile(inside + path(name)); string(data) != want {
			t.Errorf("%s inside: %q, %v", name, data, err)
		}
	}
	// Nothing changed here.
	if data, _ := os.ReadFile(path("old")); string(data) != "old" {
		t.Errorf("old: %q", data)
	}
	if err := mountInto(cmd.Process.Pid, []share{{source: path("missing"), target: path("old")}}); err == nil {
		t.Error("a missing source is no error")
	}
}

func TestContainerID(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for text, want := range map[string]string{
		"0::/system.slice/docker-" + id + ".scope\n": id, "0::/docker/" + id + "\n": id, "0::/system.slice/ci-guard-agent.service\n": "", "": "",
	} {
		got := ""
		if m := containerID.FindStringSubmatch(text); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%q: got %q", text, got)
		}
	}
}

func TestContainerEnv(t *testing.T) {
	for name, value := range containerEnv() {
		if filepath.Dir(value) != "/etc/ci-guard" {
			t.Errorf("%s=%s", name, value)
		}
	}
	for access, want := range map[policy.DockerAccess]bool{policy.DockerNone: false, policy.DockerBuild: false, policy.DockerRestricted: true, policy.DockerFull: true} {
		if got := allowsContainers(&policy.Effective{Docker: access}); got != want {
			t.Errorf("%s: %v", access, got)
		}
	}
}
