package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/georgejenkins/ci-guard/internal/monitor"
)

const (
	// neededRuns is how many runs of a workflow have to finish before its
	// baseline is good enough to compare others with.
	neededRuns = 5
	// maxRuns is how many of them are remembered.
	maxRuns = 20
	// maxNames is how many destinations are kept for a job, and for a baseline.
	// A build that looks up a new name each time would add many. The same goes
	// for programs.
	maxNames = 2000
	// maxNew is how many new ones are reported for one job.
	maxNew = 50
)

// teachers are the events whose runs a baseline is made from. Anyone can cause
// others, such as those of pull requests and comments.
var teachers = []string{"push", "schedule", "workflow_dispatch", "release"}

// baseline has what the runs of a workflow used, on one branch or on all tags.
type baseline struct {
	RepositoryID string               `json:"repository_id"`
	WorkflowRef  string               `json:"workflow_ref"`
	Runs         map[string]time.Time `json:"runs"` // when each finished
	Destinations map[string]*seen     `json:"destinations"`
	// ProgramRuns are the runs that told which programs they started. Older
	// agents don't.
	ProgramRuns map[string]time.Time `json:"program_runs,omitempty"`
	Programs    map[string]*seen     `json:"programs,omitempty"`
}

type seen struct {
	Run  string    `json:"run"` // the first one
	Last time.Time `json:"last"`
}

// workflowOf returns the name of the baseline for a job. Runs for a pull
// request are compared with those of the branch that it would change.
func workflowOf(id *Identity) string {
	workflow, ref, _ := strings.Cut(id.WorkflowRef, "@")
	switch {
	case id.BaseRef != "":
		ref = "refs/heads/" + id.BaseRef
	case strings.HasPrefix(ref, "refs/tags/"):
		ref = "refs/tags/*"
	}
	return workflow + "@" + ref
}

// destination is a hostname, a wildcard or an address with a port or protocol.
var destination = regexp.MustCompile(`^[a-zA-Z0-9*._:/\[\]-]{1,300}$`)

func isDestination(s string) bool { return destination.MatchString(s) }

// isProgram reports whether s can be the path of a program.
func isProgram(s string) bool {
	return s != "" && len(s) <= 1000 && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// compare returns what is new to a job's workflow. If the job can be trusted,
// the baseline learns it. last means that the job has ended.
func (h *History) compare(id *Identity, destinations, programs []string, last bool, now time.Time) (*monitor.Baseline, error) {
	h.teach.Lock()
	defer h.teach.Unlock()
	workflow := workflowOf(id)
	sum := sha256.Sum256([]byte(id.RepositoryID + "\n" + workflow))
	name := filepath.Join(h.baselines, hex.EncodeToString(sum[:16])+".json")
	b := &baseline{RepositoryID: id.RepositoryID, WorkflowRef: workflow}
	if data, err := os.ReadFile(name); err == nil {
		if err := json.Unmarshal(data, b); err != nil {
			return nil, fmt.Errorf("reading %s: %w", name, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	res := &monitor.Baseline{Needed: neededRuns}
	res.Runs, res.New = compareNames(id.RunID, b.Runs, b.Destinations, destinations)
	res.ProgramRuns, res.NewPrograms = compareNames(id.RunID, b.ProgramRuns, b.Programs, slices.DeleteFunc(slices.Clone(programs), monitor.IsRunnersNode))
	if id.BaseRef == "" && slices.Contains(teachers, id.EventName) && b.learn(id.RunID, destinations, programs, last, now) {
		data, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		return res, writeFile(name, data)
	}
	return res, nil
}

// compareNames counts the other runs, and returns which names none of them used.
func compareNames(run string, runs map[string]time.Time, known map[string]*seen, names []string) (n int, fresh []string) {
	for r := range runs {
		if r != run {
			n++
		}
	}
	for _, name := range names {
		// Another job of the same run may have been the first to use it.
		if s := known[name]; (s == nil || s.Run == run) && n >= neededRuns && len(fresh) < maxNew {
			fresh = append(fresh, name)
		}
	}
	return n, fresh
}

// learn adds what a job did, and reports whether that changed anything.
func (b *baseline) learn(run string, destinations, programs []string, last bool, now time.Time) bool {
	changed := learnNames(run, &b.Runs, &b.Destinations, destinations, last, now)
	// Every job starts a program, so one without any has an older agent.
	return learnNames(run, &b.ProgramRuns, &b.Programs, programs, last && len(programs) > 0, now) || changed
}

func learnNames(run string, runs *map[string]time.Time, known *map[string]*seen, names []string, last bool, now time.Time) (changed bool) {
	if *runs == nil {
		*runs = make(map[string]time.Time)
	}
	if *known == nil {
		*known = make(map[string]*seen)
	}
	for _, name := range names {
		s := (*known)[name]
		if s == nil && len(*known) < maxNames {
			s = &seen{Run: run}
			(*known)[name] = s
		}
		if s != nil && now.Sub(s.Last) > 24*time.Hour {
			s.Last, changed = now, true
		}
	}
	if _, ok := (*runs)[run]; last && !ok {
		(*runs)[run], changed = now, true
		if len(*runs) > maxRuns {
			oldest := slices.MinFunc(slices.Collect(maps.Keys(*runs)), func(x, y string) int { return (*runs)[x].Compare((*runs)[y]) })
			delete(*runs, oldest)
		}
	}
	if changed {
		// What hasn't been used for a long time is new when it comes back.
		maps.DeleteFunc(*known, func(_ string, s *seen) bool { return now.Sub(s.Last) > keep })
	}
	return changed
}
