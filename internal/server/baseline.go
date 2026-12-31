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

	"github.com/georgejenkins/musical-spork/internal/monitor"
)

const (
	// neededRuns is how many runs of a workflow have to finish before its
	// baseline is good enough to compare others with.
	neededRuns = 5
	// maxRuns is how many of them are remembered.
	maxRuns = 20
	// maxDestinations is how many destinations are kept for a job, and for a
	// baseline. A build that looks up a new name each time would add many.
	maxDestinations = 2000
	// maxNew is how many new destinations are reported for one job.
	maxNew = 50
)

// teachers are the events whose runs a baseline is made from. Anyone can cause
// others, such as those of pull requests and comments.
var teachers = []string{"push", "schedule", "workflow_dispatch", "release"}

// baseline has the destinations that the runs of a workflow used, on one branch
// or on all tags.
type baseline struct {
	RepositoryID string               `json:"repository_id"`
	WorkflowRef  string               `json:"workflow_ref"`
	Runs         map[string]time.Time `json:"runs"` // when each finished
	Destinations map[string]*seen     `json:"destinations"`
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

// compare returns which of a job's destinations are new to its workflow. If the
// job can be trusted, the baseline learns them. last means that it has ended.
func (h *History) compare(id *Identity, destinations []string, last bool, now time.Time) (*monitor.Baseline, error) {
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
	for run := range b.Runs {
		if run != id.RunID {
			res.Runs++
		}
	}
	for _, d := range destinations {
		// Another job of the same run may have been the first to use it.
		if s := b.Destinations[d]; (s == nil || s.Run == id.RunID) && res.Runs >= neededRuns && len(res.New) < maxNew {
			res.New = append(res.New, d)
		}
	}
	if id.BaseRef == "" && slices.Contains(teachers, id.EventName) && b.learn(id.RunID, destinations, last, now) {
		data, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		return res, writeFile(name, data)
	}
	return res, nil
}

// learn adds what a job did, and reports whether that changed anything.
func (b *baseline) learn(run string, destinations []string, last bool, now time.Time) (changed bool) {
	if b.Destinations == nil {
		b.Runs, b.Destinations = make(map[string]time.Time), make(map[string]*seen)
	}
	for _, d := range destinations {
		s := b.Destinations[d]
		if s == nil && len(b.Destinations) < maxDestinations {
			s = &seen{Run: run}
			b.Destinations[d] = s
		}
		if s != nil && now.Sub(s.Last) > 24*time.Hour {
			s.Last, changed = now, true
		}
	}
	if _, ok := b.Runs[run]; last && !ok {
		b.Runs[run], changed = now, true
		if len(b.Runs) > maxRuns {
			oldest := slices.MinFunc(slices.Collect(maps.Keys(b.Runs)), func(x, y string) int { return b.Runs[x].Compare(b.Runs[y]) })
			delete(b.Runs, oldest)
		}
	}
	if changed {
		// What hasn't been used for a long time is new when it comes back.
		maps.DeleteFunc(b.Destinations, func(_ string, s *seen) bool { return now.Sub(s.Last) > keep })
	}
	return changed
}
