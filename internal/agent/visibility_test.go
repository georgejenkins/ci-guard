package agent

import (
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
	if got, err := cgroupOf(proc, root, 7); err != nil || got != info.Sys().(*syscall.Stat_t).Ino {
		t.Errorf("got %d, %v", got, err)
	}
	for _, pid := range []int{8, 9, 10} {
		if got, err := cgroupOf(proc, root, pid); err == nil {
			t.Errorf("process %d: got %d", pid, got)
		}
	}
}
