package agent

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCgroupOf(t *testing.T) {
	dir := t.TempDir()
	group := filepath.Join(dir, "cgroup/system.slice/runner.service")
	for _, d := range []string{"proc/7", "proc/8", "proc/9"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.MkdirAll(group, 0o755)
	os.WriteFile(filepath.Join(dir, "proc/7/cgroup"), []byte("1:cpu:/a\n0::/system.slice/runner.service\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "proc/8/cgroup"), []byte("1:cpu:/a\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "proc/9/cgroup"), []byte("0::/gone\n"), 0o644)
	info, err := os.Stat(group)
	if err != nil {
		t.Fatal(err)
	}
	proc, root := filepath.Join(dir, "proc"), filepath.Join(dir, "cgroup")
	if folder, got, err := cgroupOf(proc, root, 7); err != nil || folder != group || got != info.Sys().(*syscall.Stat_t).Ino {
		t.Errorf("got %s, %d, %v", folder, got, err)
	}
	for _, pid := range []int{8, 9, 10} {
		if _, got, err := cgroupOf(proc, root, pid); err == nil {
			t.Errorf("process %d: got %d", pid, got)
		}
	}
}

func TestTrustIn(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "etc")
	root := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o755), os.WriteFile(name, []byte(text), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(outside, "secret"), "outside")
	write(filepath.Join(root, "etc/pki/extracted/bundle.pem"), "roots")
	os.MkdirAll(filepath.Join(root, "etc/pki/tls/certs"), 0o755)
	// A link means what it does in the container.
	if err := os.Symlink("/etc/pki/extracted/bundle.pem", filepath.Join(root, "etc/pki/tls/certs/ca-bundle.crt")); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(root, "etc/ssl/certs"), 0o755)
	if err := os.Symlink("../../../../../.."+outside+"/secret", filepath.Join(root, "etc/ssl/certs/ca-certificates.crt")); err != nil {
		t.Fatal(err)
	}
	if err := trustIn(root, "ours\n"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "etc/pki/extracted/bundle.pem")); string(got) != "roots\nours\n" {
		t.Errorf("got %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(outside, "secret")); string(got) != "outside" {
		t.Errorf("a file outside the container changed to %q", got)
	}
}
