package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/georgejenkins/musical-spork/internal/api"
	"github.com/georgejenkins/musical-spork/internal/monitor"
)

const (
	// maxJobEvents is how much is kept for one job, in bytes. Most jobs need
	// less than a hundredth of it. alertReserve is on top of that and only for
	// alerts, so that a job can't hide one behind a flood of other events.
	maxJobEvents = 8 << 20
	alertReserve = 1 << 20
	// maxOpen is how many jobs are remembered before idle ones are forgotten.
	maxOpen = 1000
	idle    = time.Hour
)

// History keeps what agents saw. Each job has a file, which only grows: a step
// that takes over the agent can add to it, but can't take anything back.
type History struct {
	dir       string
	baselines string // the folder with them

	mu   sync.Mutex
	jobs map[string]*jobHistory
	// teach is held while a baseline changes.
	teach sync.Mutex
}

// Line is one line of a job's file: a report from its agent, or an alert from
// the server itself.
type Line struct {
	Time         time.Time       `json:"time"`
	Number       int64           `json:"number,omitempty"`
	Events       []monitor.Event `json:"events,omitempty"`
	Destinations []string        `json:"destinations,omitempty"`
	Last         bool            `json:"last,omitempty"`

	Alert  string `json:"alert,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Repository and Run are only set if the job never asked for its policy.
	Repository string `json:"repository,omitempty"`
	Run        string `json:"run,omitempty"`
}

// jobHistory is what the server remembers of a job's file.
type jobHistory struct {
	mu           sync.Mutex
	used         time.Time
	loaded       bool
	number       int64 // of the last report
	destinations []string
	known        map[string]bool // the same
	reported     map[string]bool // new destinations that are in the server's log
	full         bool
}

// OpenHistory returns a history in a data folder.
func OpenHistory(data string) (*History, error) {
	h := &History{dir: filepath.Join(data, "events"), baselines: filepath.Join(data, "baselines"), jobs: make(map[string]*jobHistory)}
	return h, errors.Join(os.MkdirAll(h.dir, 0o700), os.MkdirAll(h.baselines, 0o700))
}

func (h *History) file(job string) string { return filepath.Join(h.dir, job+".jsonl") }

// open returns a job's history, locked.
func (h *History) open(job string, now time.Time) (*jobHistory, error) {
	h.mu.Lock()
	if len(h.jobs) >= maxOpen {
		for k, j := range h.jobs {
			if j.mu.TryLock() {
				if now.Sub(j.used) > idle {
					delete(h.jobs, k)
				}
				j.mu.Unlock()
			}
		}
	}
	j := h.jobs[job]
	if j == nil {
		j = &jobHistory{used: now}
		h.jobs[job] = j
	}
	h.mu.Unlock()

	j.mu.Lock()
	j.used = now
	if j.loaded {
		return j, nil
	}
	lines, err := readLines(h.file(job))
	if err != nil {
		j.mu.Unlock()
		return nil, err
	}
	j.known, j.reported = make(map[string]bool), make(map[string]bool)
	for _, l := range lines {
		j.number = max(j.number, l.Number)
		j.add(l.Destinations)
	}
	j.loaded = true
	return j, nil
}

func (j *jobHistory) add(destinations []string) {
	for _, d := range destinations {
		if !j.known[d] && len(j.known) < maxDestinations {
			j.known[d] = true
			j.destinations = append(j.destinations, d)
		}
	}
}

// Add keeps a report of a job's agent and compares the job with its workflow's
// baseline. A report that is known already changes nothing. found has the new
// destinations that weren't found before.
func (h *History) Add(b *Binding, r *api.EventsReport, now time.Time) (res *api.EventsResponse, found []string, err error) {
	j, err := h.open(refOf(&b.Identity).key(), now)
	if err != nil {
		return nil, nil, err
	}
	defer j.mu.Unlock()
	if r.Number > j.number {
		l := Line{Time: now, Number: r.Number, Last: r.Last}
		for _, e := range r.Events {
			if e.Clean() {
				l.Events = append(l.Events, e)
			}
		}
		for _, d := range r.Destinations[:min(len(r.Destinations), api.MaxDestinations)] {
			if isDestination(d) {
				l.Destinations = append(l.Destinations, d)
			}
		}
		if err := h.write(j, b, &l); err != nil {
			return nil, nil, err
		}
		j.number = r.Number
		j.add(l.Destinations)
	}
	base, err := h.compare(&b.Identity, j.destinations, r.Last, now)
	if err != nil {
		return nil, nil, err
	}
	for _, d := range base.New {
		if !j.reported[d] {
			j.reported[d] = true
			found = append(found, d)
		}
	}
	return &api.EventsResponse{Full: j.full, Baseline: base}, found, nil
}

// write adds a line to a job's file, or as much of it as still fits.
func (h *History) write(j *jobHistory, b *Binding, l *Line) error {
	name := h.file(refOf(&b.Identity).key())
	size := int64(0)
	if info, err := os.Stat(name); err == nil {
		size = info.Size()
	}
	data, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if size+int64(len(data)) > maxJobEvents {
		j.full = true
		l.Events = slices.DeleteFunc(l.Events, func(e monitor.Event) bool { return e.Alert == nil })
		if data, err = json.Marshal(l); err != nil {
			return err
		}
		if size+int64(len(data)) > maxJobEvents+alertReserve {
			return nil
		}
	}
	return appendLine(name, data)
}

// Note keeps an alert that the server raised itself.
func (h *History) Note(ref jobRef, bound bool, alert, detail string, now time.Time) error {
	l := Line{Time: now, Alert: alert, Detail: detail}
	if !bound {
		l.Repository, l.Run = ref.Repository, ref.RunID
	}
	data, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return appendLine(h.file(ref.key()), data)
}

// Prune deletes the events of jobs that ended long ago, and the baselines of
// workflows that no longer run.
func (h *History) Prune(now time.Time) error {
	return errors.Join(prune(h.dir, now), prune(h.baselines, now))
}

func appendLine(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	// The line break comes first, so that a line that was cut off by a crash
	// or a full disk doesn't spoil the next one.
	_, err = f.Write(append([]byte("\n"), data...))
	return errors.Join(err, f.Close())
}

// readLines returns the lines of a job's file, without any that were cut off.
func readLines(name string) (lines []Line, err error) {
	f, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer f.Close()
	for r := bufio.NewReader(f); ; {
		data, err := r.ReadBytes('\n')
		var l Line
		if json.Unmarshal(bytes.TrimSpace(data), &l) == nil {
			lines = append(lines, l)
		}
		if errors.Is(err, io.EOF) {
			return lines, nil
		} else if err != nil {
			return lines, err
		}
	}
}

// Job is what the server keeps about one job.
type Job struct {
	ID, Attempt string
	// Binding is nil if the job never asked for its policy.
	Binding *Binding
	Lines   []Line
}

// Events returns the last version of each of the job's events.
func (j *Job) Events() []monitor.Event {
	var out []monitor.Event
	index := make(map[string]int)
	for _, l := range j.Lines {
		for _, e := range l.Events {
			if i, ok := index[e.ID]; ok {
				out[i] = e
				continue
			}
			index[e.ID] = len(out)
			out = append(out, e)
		}
	}
	return out
}

// ReadJobs calls f with each job in a data folder that has events, the one that
// ended first coming first. use says which ones to include. Its argument is nil
// for a job that never asked for its policy.
func ReadJobs(data string, since time.Time, use func(*Binding) bool, f func(*Job) error) error {
	dir := filepath.Join(data, "events")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	store := &Store{filepath.Join(data, "bindings")}
	type file struct {
		name string
		mod  time.Time
	}
	var files []file
	for _, e := range entries {
		if info, err := e.Info(); err == nil && strings.HasSuffix(e.Name(), ".jsonl") && !info.ModTime().Before(since) {
			files = append(files, file{e.Name(), info.ModTime()})
		}
	}
	slices.SortStableFunc(files, func(a, b file) int { return a.mod.Compare(b.mod) })
	for _, e := range files {
		id, attempt, _ := strings.Cut(strings.TrimSuffix(e.name, ".jsonl"), "-")
		if !isID(id) || !isID(attempt) {
			continue
		}
		b, err := store.Get(id, attempt)
		if err != nil {
			return err
		}
		if !use(b) {
			continue
		}
		lines, err := readLines(filepath.Join(dir, e.name))
		if err != nil {
			return err
		}
		if err := f(&Job{id, attempt, b, lines}); err != nil {
			return err
		}
	}
	return nil
}
