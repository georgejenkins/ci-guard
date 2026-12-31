package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/georgejenkins/musical-spork/internal/monitor"
	"github.com/georgejenkins/musical-spork/internal/policy"
	"github.com/georgejenkins/musical-spork/internal/redact"
	"github.com/georgejenkins/musical-spork/internal/source"
	"github.com/georgejenkins/musical-spork/internal/tetragon"
)

const (
	// A formatter can change thousands of files. These limits leave room for
	// other alerts.
	maxPerProcess = 20
	maxPerJob     = 500
	maxTrees      = 100
	// treeInterval is how often the files themselves are compared.
	treeInterval = 30 * time.Second
	// indexDelay is how long a new index may take to be in place after the
	// event about it.
	indexDelay = time.Second
)

// sources notices changes to the files that git checked out into the job's
// workspace. Tetragon says who is about to change one. Comparing the files
// finds the rest, such as those changed before Tetragon knew their names.
//
// Paths in events are those in the file system that has the workspace. They
// are the same in a container.
type sources struct {
	monitor  *monitor.Monitor
	tetragon interface {
		WatchFiles(ctx context.Context, files, folders []string) error
	}
	runner []int  // process IDs
	folder string // the workspace on the VM
	inner  string // its path in its file system
	log    io.Writer

	wake chan struct{} // has a value while there may be a new index

	checking sync.Mutex // held while trees are compared
	mu       sync.Mutex
	trees    map[string]*tree // by the path of the index in events
	files    map[string]*tree // by their path in events; folders too
	reported map[string]bool  // files with an alert, by their path in events
	each     map[string]int   // alerts by exec ID
	alerts   int              // all of them
	watched  int              // names that Tetragon knows
}

// tree is a work tree that git filled.
type tree struct {
	owner   monitor.Process // the step's process that did it first
	stale   time.Time       // when the index was written, or zero if it was read since
	files   *source.Tree
	folders []string
}

func newSources(m *monitor.Monitor, t *tetragon.Tetragon, runner []int, folder string, log io.Writer) (*sources, error) {
	folder, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return nil, err
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	return &sources{
		monitor: m, tetragon: t, runner: runner, folder: folder, inner: innerPath(string(mounts), folder), log: log,
		wake: make(chan struct{}, 1), trees: make(map[string]*tree), files: make(map[string]*tree), reported: make(map[string]bool), each: make(map[string]int),
	}, nil
}

// innerPath returns the path that a file has in its own file system.
func innerPath(mountinfo, name string) string {
	best, root := "", "/"
	for line := range strings.Lines(mountinfo) {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		at := unescape(f[4])
		// A later mount covers an earlier one.
		if (at == "/" || name == at || strings.HasPrefix(name, at+"/")) && len(at) >= len(best) {
			best, root = at, unescape(f[3])
		}
	}
	rel, err := filepath.Rel(best, name)
	if err != nil {
		return name
	}
	return filepath.Join(root, rel)
}

// unescape reads a path in mountinfo, which has octal codes for some characters.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// top returns the process that a step began with.
func (s *sources) top(chain monitor.Chain) monitor.Process {
	for i, p := range chain[:len(chain)-1] {
		if next := chain[i+1]; slices.Contains(s.runner, next.PID) || strings.HasPrefix(path.Base(next.Binary), "containerd-shim") {
			return p
		}
	}
	return chain[len(chain)-1]
}

// checkedOut handles an event about a new index.
func (s *sources) checkedOut(t time.Time, chain monitor.Chain, index string) {
	if !strings.Contains(index, "/.git/") || !strings.HasPrefix(index, s.inner+"/") {
		return
	}
	owner := s.top(chain)
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.trees[index]
	if r == nil {
		if len(s.trees) >= maxTrees {
			return
		}
		r = &tree{owner: owner}
		s.trees[index] = r
	}
	// What git does in later steps is a change like any other.
	if r.owner.ExecID != owner.ExecID {
		return
	}
	r.stale = t
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// changed handles an event about files that are about to change.
func (s *sources) changed(t time.Time, chain monitor.Chain, paths ...string) {
	owner, git := s.top(chain), path.Base(chain[0].Binary)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range paths {
		r := s.files[p]
		if r == nil || (r.owner.ExecID == owner.ExecID && (git == "git" || strings.HasPrefix(git, "git-"))) {
			continue
		}
		s.reported[p] = true
		if slices.Contains(r.folders, p) {
			for f, other := range s.files {
				if other == r && strings.HasPrefix(f, p+"/") {
					s.reported[f] = true
				}
			}
			p += "/"
		}
		s.alert(t, chain, p)
		return
	}
}

// alert raises an alert, unless there are too many. s.mu must be held.
func (s *sources) alert(t time.Time, chain monitor.Chain, name string) {
	id := ""
	if len(chain) > 0 {
		id = chain[0].ExecID
	}
	if s.alerts++; s.alerts > maxPerJob {
		chain = nil
	} else {
		s.each[id]++
	}
	detail := "more files"
	if s.alerts <= maxPerJob && s.each[id] <= maxPerProcess {
		detail = redact.Text(strings.TrimPrefix(name, s.inner+"/"))
	}
	if len(chain) > 0 {
		s.monitor.Alert(t, chain, policy.AlertSourceChanged, detail, false)
	} else {
		s.monitor.SourceChanged(t, detail)
	}
}

// watch follows checkouts until ctx ends.
func (s *sources) watch(ctx context.Context) {
	tick := time.NewTicker(treeInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
			for _, index := range s.stale() {
				if err := s.add(ctx, index); err != nil && ctx.Err() == nil {
					s.monitor.Gap("Some source files weren't watched for changes: " + redact.Text(err.Error()))
				}
			}
		case <-tick.C:
		}
		s.compare(false)
	}
}

func (s *sources) stale() (list []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for index, r := range s.trees {
		if !r.stale.IsZero() {
			list = append(list, index)
		}
	}
	slices.Sort(list)
	return list
}

// outer returns the VM's path for one in an event.
func (s *sources) outer(p string) string { return s.folder + strings.TrimPrefix(p, s.inner) }

// add begins to watch what git checked out.
func (s *sources) add(ctx context.Context, index string) error {
	s.mu.Lock()
	r := s.trees[index]
	written := r.stale
	r.stale = time.Time{}
	s.mu.Unlock()

	name := s.outer(index)
	waitFor(ctx, name, written)
	dir := source.WorkTree(s.folder, name)
	if dir == "" {
		return nil // not one that this job builds from
	}
	files, err := source.Open(dir, name)
	if files == nil {
		return err
	}
	inner := s.inner + strings.TrimPrefix(dir, s.folder)
	folders := make(map[string]bool)
	var names []string
	for _, p := range files.Paths() {
		names = append(names, inner+"/"+p)
		for d := path.Dir(p); d != "."; d = path.Dir(d) {
			folders[inner+"/"+d] = true
		}
	}

	s.mu.Lock()
	r.files, r.folders = files, slices.Sorted(maps.Keys(folders))
	var more, moreFolders []string
	pick := func(from []string) (to []string) {
		for _, p := range from {
			if s.files[p] == nil && s.watched < tetragon.MaxFiles {
				s.watched++
				to = append(to, p)
				s.files[p] = r
			}
		}
		return to
	}
	moreFolders = pick(r.folders)
	more = pick(names)
	s.mu.Unlock()
	if len(more) == 0 {
		return err
	}
	start := time.Now()
	err = errors.Join(err, s.tetragon.WatchFiles(ctx, more, moreFolders))
	fmt.Fprintf(s.log, "watching %d source files after %.1f s\n", len(names), time.Since(start).Seconds())
	return err
}

// waitFor waits until a file was changed after a time.
func waitFor(ctx context.Context, name string, t time.Time) {
	for end := time.Now().Add(indexDelay); time.Now().Before(end) && ctx.Err() == nil; time.Sleep(10 * time.Millisecond) {
		// The kernel's times for files are a little behind.
		if info, err := os.Lstat(name); err == nil && info.Sys().(*syscall.Stat_t).Ctim.Nano() >= t.Add(-10*time.Millisecond).UnixNano() {
			return
		}
	}
}

// compare looks for files that differ from what was checked out. It leaves out
// work trees that git may still be working on, unless final is set.
func (s *sources) compare(final bool) {
	s.checking.Lock()
	defer s.checking.Unlock()
	s.mu.Lock()
	var list []*source.Tree
	for _, r := range s.trees {
		if r.files != nil && r.stale.IsZero() && (final || syscall.Kill(r.owner.PID, 0) != nil) {
			list = append(list, r.files)
		}
	}
	s.mu.Unlock()
	for _, files := range list {
		for _, c := range files.Changed() {
			name := s.inner + strings.TrimPrefix(files.Dir, s.folder) + "/" + c.Path
			s.mu.Lock()
			if !s.reported[name] {
				s.reported[name] = true
				if c.Time.IsZero() {
					c.Time = time.Now()
				}
				s.alert(c.Time, nil, name)
			}
			s.mu.Unlock()
		}
	}
}
