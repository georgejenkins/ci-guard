package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/runnerlog"
	"github.com/georgejenkins/ci-guard/internal/tetragon"
)

func TestRunnerFiles(t *testing.T) {
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string) string {
		file := filepath.Join(top, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		return file
	}
	r := &runner{root: filepath.Join(top, "runner"), log: write("runner/_diag/Worker_1.log")}
	want := []string{
		r.log, write("runner/bin/Runner.Worker"), write("shared/externals/node24/bin/node"),
		write("work/_actions/actions/checkout/v4/dist/index.js"), write("work/_actions/actions/checkout/v4.completed"),
	}
	others := []string{write("runner/_diag/pages/1.log"), write("shared/externals/node24/lib/npm.js"), write("work/api/api/main.go")}
	if err := os.Symlink(filepath.Join(top, "shared/externals"), filepath.Join(r.root, "externals")); err != nil {
		t.Fatal(err)
	}
	inode := func(name string) uint64 {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		return info.Sys().(*syscall.Stat_t).Ino
	}
	secret := write("runner/.credentials")
	m := monitor.New(runnerlog.New(), time.Now(), []int{1})
	// The folder is a file system of its own that begins at /disk.
	mounts := fmt.Sprintf("1 0 8:1 / / rw - ext4 a rw\n2 1 8:2 /disk %s rw - ext4 b rw\n", top)
	f, err := findRunnerFiles(m, r, filepath.Join(top, "work/api/api/../../_actions"), mounts)
	if err != nil {
		t.Fatal(err)
	}
	rules := f.rules(true)
	for _, name := range want {
		// Moving a folder above one would change it too.
		for ; name != top; name = filepath.Dir(name) {
			if !slices.Contains(rules.Inodes, inode(name)) {
				t.Errorf("%s isn't protected", name)
			}
		}
	}
	for _, name := range append(others, filepath.Join(top, "work/api")) {
		if slices.Contains(rules.Inodes, inode(name)) {
			t.Errorf("%s is protected", name)
		}
	}
	if len(rules.Secrets) != 1 || rules.Secrets[inode(secret)] != secret || slices.Contains(rules.Inodes, inode(secret)) {
		t.Errorf("credentials: %v", rules.Secrets)
	}
	var s syscall.Stat_t
	if err := syscall.Stat(top, &s); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rules.Devices, tetragon.Device(s.Dev)) || !rules.Block {
		t.Errorf("got %+v", rules)
	}

	at := func(pid int) monitor.Chain {
		return monitor.Chain{{ExecID: fmt.Sprint(pid), PID: pid, Binary: "/usr/bin/sed", Container: "0123456789"}, {ExecID: "1", PID: 1}}
	}
	now := time.Now()
	rules.Changed(now, at(5), true, "/disk/work/_actions/actions/checkout/v4/dist/index.js")
	rules.Changed(now, at(5), true, "/disk/work/tmp", "/disk/work/_actions/actions/checkout/v4/dist/index.js")
	rules.Changed(now, at(6), false, "/disk/runner/bin/Runner.Worker")
	rules.Changed(now, at(6), true, "/disk/runner/_diag/Worker_1.log")
	rules.Changed(now, at(6), true, "/tmp/a-hard-link")
	var got []string
	for _, a := range m.Report(now).Alerts {
		got = append(got, fmt.Sprintln(a.Name, a.Detail, a.Blocked, a.Count))
	}
	slices.Sort(got)
	if want := "action-changed /disk/runner/bin/Runner.Worker false 1\naction-changed /tmp/a-hard-link true 1\naction-changed actions/checkout/v4/dist/index.js true 2\ntampering tried to write to the runner's log true 1\n"; strings.Join(got, "") != want {
		t.Errorf("got\n%s", strings.Join(got, ""))
	}
	for i := range 2 * maxPerJob {
		rules.Changed(now, at(10+i%5), true, fmt.Sprintf("/disk/work/_actions/x/%d", i))
	}
	alerts := m.Report(now).Alerts
	if n := len(alerts); n != 4+5*(maxPerProcess+1) || !slices.ContainsFunc(alerts, func(a monitor.ReportAlert) bool { return a.Name == policy.AlertActionChanged && a.Detail == moreFiles }) {
		t.Errorf("got %d alerts", n)
	}

	// A job without actions has no folder for them.
	if f, err := findRunnerFiles(m, r, filepath.Join(top, "missing"), mounts); err != nil || !f.names["/disk/runner/bin/Runner.Worker"] {
		t.Errorf("got %v", err)
	}
	r.root = filepath.Join(top, "missing")
	if _, err := findRunnerFiles(m, r, filepath.Join(top, "work/_actions"), mounts); err == nil {
		t.Error("a missing folder of the runner was ignored")
	}
}
