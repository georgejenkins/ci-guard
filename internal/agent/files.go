package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/redact"
	"github.com/georgejenkins/ci-guard/internal/tetragon"
)

const (
	// A formatter can change thousands of files. These limits leave room for
	// other alerts.
	maxPerProcess = 20
	maxPerJob     = 500
	moreFiles     = "more files"
	// maxRunnerFiles keeps their policy below what Tetragon accepts.
	maxRunnerFiles = 100000
)

// alertLimit limits the alerts about files.
type alertLimit struct {
	each map[string]int // by exec ID
	all  int
}

func newAlertLimit() alertLimit { return alertLimit{each: make(map[string]int)} }

// next counts an alert that a process causes. It returns whether the alert may
// name the file, and the process.
func (l *alertLimit) next(execID string) (file, process bool) {
	if l.all++; l.all > maxPerJob {
		return false, false
	}
	l.each[execID]++
	return l.each[execID] <= maxPerProcess, true
}

// runnerFiles are files that later steps depend on, although every step could
// change them: the actions that the runner downloaded, the runner's programs
// and its log. Paths in events are those in the files' own file system.
type runnerFiles struct {
	monitor *monitor.Monitor
	actions string          // their folder, as in events
	log     string          // the same
	names   map[string]bool // of all of them, as in events
	inodes  map[uint64]bool
	devices map[uint32]bool
	secrets map[uint64]string

	mu    sync.Mutex
	limit alertLimit
}

// findRunnerFiles lists them. actions is the folder that the runner downloaded
// them to. It is missing if there are none.
func findRunnerFiles(m *monitor.Monitor, r *runner, actions, mountinfo string) (*runnerFiles, error) {
	f := &runnerFiles{monitor: m, names: make(map[string]bool), inodes: make(map[uint64]bool), devices: make(map[uint32]bool), secrets: make(map[uint64]string), limit: newAlertLimit()}
	add := func(name string, info fs.FileInfo) {
		s := info.Sys().(*syscall.Stat_t)
		f.names[innerPath(mountinfo, name)] = true
		f.inodes[s.Ino] = true
		f.devices[tetragon.Device(s.Dev)] = true
	}
	// Moving one of the folders above a file would do as well as changing it.
	tree := func(top string) error {
		for dir := filepath.Dir(top); dir != "/" && dir != "."; dir = filepath.Dir(dir) {
			info, err := os.Lstat(dir)
			if err != nil {
				return err
			}
			add(dir, info)
		}
		return filepath.WalkDir(top, func(name string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			if add(name, info); len(f.inodes) > maxRunnerFiles {
				return fmt.Errorf("there are more than %d", maxRunnerFiles)
			}
			return nil
		})
	}

	tops := []string{r.log, filepath.Join(r.root, "bin")}
	// Of its copies of Node.js, the runner only uses the program itself.
	if tools := r.tools(); tools != "" {
		nodes, err := filepath.Glob(filepath.Join(tools, "*", "bin"))
		if err != nil {
			return nil, err
		}
		tops = append(tops, nodes...)
	}
	if real, err := filepath.EvalSymlinks(actions); err == nil {
		tops = append(tops, real)
		f.actions = innerPath(mountinfo, real)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	f.log = innerPath(mountinfo, r.log)
	for _, name := range tetragon.RunnerCredentials(r.root) {
		// They can be missing, because the runner can also keep them in memory.
		info, err := os.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		s := info.Sys().(*syscall.Stat_t)
		f.secrets[s.Ino], f.devices[tetragon.Device(s.Dev)] = name, true
	}
	for _, t := range tops {
		if real, err := filepath.EvalSymlinks(t); err != nil {
			return nil, err
		} else if err := tree(real); err != nil {
			return nil, err
		}
	}
	return f, nil
}

func (f *runnerFiles) rules(block bool) *tetragon.Files {
	return &tetragon.Files{
		Inodes: slices.Sorted(maps.Keys(f.inodes)), Devices: slices.Sorted(maps.Keys(f.devices)),
		Secrets: f.secrets, Block: block, Changed: f.changed,
	}
}

// changed handles an event about a file that is about to change.
func (f *runnerFiles) changed(t time.Time, chain monitor.Chain, blocked bool, paths ...string) {
	name := paths[0]
	if i := slices.IndexFunc(paths, func(p string) bool { return f.names[p] }); i >= 0 {
		name = paths[i]
	}
	if name == f.log {
		f.monitor.Alert(t, chain, policy.AlertTampering, "tried to write to the runner's log", blocked)
		return
	}
	f.mu.Lock()
	named, known := f.limit.next(chain[0].ExecID)
	f.mu.Unlock()
	if !known {
		return
	}
	detail := moreFiles
	if rest, ok := strings.CutPrefix(name, f.actions+"/"); named && ok && f.actions != "" {
		detail = redact.Text(rest)
	} else if named {
		detail = redact.Text(name)
	}
	f.monitor.Alert(t, chain, policy.AlertActionChanged, detail, blocked)
}

// checkRunnerFiles makes sure that the rules work. The agent may not write to
// the runner's log either.
func checkRunnerFiles(r *runner) error {
	file, err := os.OpenFile(r.log, os.O_WRONLY|os.O_APPEND, 0)
	if err == nil {
		file.Close()
		return errors.New("the rules for the runner's files have no effect")
	}
	if !errors.Is(err, syscall.EPERM) {
		return err
	}
	return nil
}
