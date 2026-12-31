package agent

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/georgejenkins/musical-spork/internal/monitor"
	"github.com/georgejenkins/musical-spork/internal/policy"
	"github.com/georgejenkins/musical-spork/internal/runnerlog"
)

type fakeWatcher struct{ files, folders []string }

func (f *fakeWatcher) WatchFiles(_ context.Context, files, folders []string) error {
	f.files, f.folders = append(f.files, files...), append(f.folders, folders...)
	return nil
}

func TestSources(t *testing.T) {
	folder := t.TempDir()
	run := func(script string) {
		t.Helper()
		cmd := exec.Command("bash", "-ec", script)
		cmd.Dir = folder
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	run("mkdir -p src/deep; echo a > src/a.c; echo b > src/deep/b.c; echo c > c.txt; echo d > d.txt; git init -q; git add .")

	const inner = "/fs/w" // as if the workspace were on a disk of its own
	runnerProcess := monitor.Process{ExecID: "w", PID: 999999100, Binary: "/r/Runner.Worker"}
	checkout := monitor.Process{ExecID: "co", PID: 999999200, Binary: "/usr/bin/node", Start: time.Now()}
	git := monitor.Process{ExecID: "g", PID: 999999201, Binary: "/usr/bin/git", Start: time.Now()}
	step := monitor.Process{ExecID: "s", PID: 999999300, Binary: "/usr/bin/bash", Start: time.Now()}
	sed := monitor.Process{ExecID: "sed", PID: 999999301, Binary: "/usr/bin/sed", Start: time.Now()}
	log := runnerlog.New()
	log.Line("["+time.Now().UTC().Add(-time.Minute).Format("2006-01-02 15:04:05Z")+" INFO StepsRunner] Processing step: DisplayName='Run x'", time.Now())
	m := monitor.New(log, time.Now(), []int{runnerProcess.PID})
	watcher := new(fakeWatcher)
	s := &sources{
		monitor: m, tetragon: watcher, runner: []int{runnerProcess.PID}, folder: folder, inner: inner, log: io.Discard, wake: make(chan struct{}, 1),
		trees: make(map[string]*tree), files: make(map[string]*tree), reported: make(map[string]bool), each: make(map[string]int),
	}
	details := func() (list []string) {
		for _, a := range m.Report(time.Now()).Alerts {
			if a.Name != policy.AlertSourceChanged {
				t.Errorf("got %+v", a)
			}
			list = append(list, strings.TrimSpace(filepath.Base(a.Program)+" "+a.Detail))
		}
		slices.Sort(list)
		return list
	}
	now := time.Now()
	s.checkedOut(now, monitor.Chain{git, checkout, runnerProcess}, inner+"/node_modules/x/index")
	s.checkedOut(now, monitor.Chain{git, checkout, runnerProcess}, "/elsewhere/.git/index")
	if len(s.stale()) != 0 {
		t.Fatalf("watches %q", s.stale())
	}
	s.checkedOut(now, monitor.Chain{git, checkout, runnerProcess}, inner+"/.git/index")
	if err := s.add(t.Context(), inner+"/.git/index"); err != nil {
		t.Fatal(err)
	}
	if want := []string{inner + "/c.txt", inner + "/d.txt", inner + "/src/a.c", inner + "/src/deep/b.c"}; !slices.Equal(watcher.files, want) || !slices.Equal(watcher.folders, []string{inner + "/src", inner + "/src/deep"}) {
		t.Errorf("watches %q and %q", watcher.files, watcher.folders)
	}
	// Git may change files again in the step that checked them out.
	s.changed(now, monitor.Chain{git, checkout, runnerProcess}, inner+"/c.txt")
	s.compare(false)
	if got := details(); got != nil {
		t.Errorf("after the checkout: %q", got)
	}
	s.changed(now, monitor.Chain{sed, step, runnerProcess}, inner+"/src/sedX", inner+"/src/a.c")
	s.changed(now, monitor.Chain{sed, step, runnerProcess}, inner+"/new.txt")
	s.changed(now, monitor.Chain{{ExecID: "g2", PID: 999999302, Binary: "/usr/bin/git", Start: time.Now()}, step, runnerProcess}, inner+"/c.txt")
	// Nobody saw this one.
	run("echo changed > src/a.c; echo changed > d.txt")
	s.compare(false)
	if got, want := details(), []string{". d.txt", "git c.txt", "sed src/a.c"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	// Moving a folder covers what is in it.
	s.changed(now, monitor.Chain{{ExecID: "mv", PID: 999999303, Binary: "/usr/bin/mv", Start: time.Now()}, step, runnerProcess}, inner+"/src", inner+"/old")
	run("mv src old")
	s.compare(false)
	if got, want := details(), []string{". d.txt", "git c.txt", "mv src/", "sed src/a.c"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	// Later work of git on the same tree doesn't make its state the right one.
	s.checkedOut(time.Now(), monitor.Chain{git, step, runnerProcess}, inner+"/.git/index")
	if len(s.stale()) != 0 {
		t.Error("a later step replaced the list of files")
	}
	// A flood leaves room for other alerts.
	for i := range 3000 {
		p := monitor.Process{ExecID: "f" + string(rune('a'+i%50)), PID: 999999400 + i%50, Binary: "/usr/bin/fmt", Start: time.Now()}
		name := inner + "/gen/" + strings.Repeat("x", i%1000) + "y"
		s.files[name] = s.trees[inner+"/.git/index"]
		s.changed(now, monitor.Chain{p, step, runnerProcess}, name)
	}
	if n := len(m.Report(time.Now()).Alerts); n > maxPerJob+50 {
		t.Errorf("%d alerts", n)
	}
	if md := m.Report(time.Now()).Markdown(); strings.Count(md, "Changed a source file") > 8 || !strings.Contains(md, "more files") {
		t.Errorf("summary has %d rows", strings.Count(md, "Changed a source file"))
	}
}

func TestInnerPath(t *testing.T) {
	const mounts = `22 1 8:1 / / rw - ext4 /dev/sda1 rw
30 22 0:5 / /proc rw - proc proc rw
41 22 8:17 /data /mnt rw - ext4 /dev/sdb1 rw
42 22 8:17 /a\040b/work /home/runner/work rw - ext4 /dev/sdb1 rw
`
	for name, want := range map[string]string{
		"/home/runner/work/x/x": "/a b/work/x/x",
		"/home/runner/worker/x": "/home/runner/worker/x",
		"/mnt/w":                "/data/w",
		"/mnt":                  "/data",
		"/w":                    "/w",
	} {
		if got := innerPath(mounts, name); got != want {
			t.Errorf("%s: got %s, want %s", name, got, want)
		}
	}
}
