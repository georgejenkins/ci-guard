// Package runnerlog reads workflow steps from the runner's diagnostic log.
//
// The runner has no API for step names, so this depends on the wording of its
// Worker_*.log file. The log belongs to the runner's user, so a hostile step
// can write false lines to it: the result is for display, never for decisions.
package runnerlog

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SetupStep is the name GitHub shows for the work before the first step.
const SetupStep = "Set up job"

// Step is one workflow step. Index 0 is the job's setup.
type Step struct {
	Index      int
	Name       string
	Start      time.Time
	End        time.Time // zero while running
	Background bool
}

// Process is a process that the runner started.
type Process struct {
	PID  int
	Time time.Time
	// Steps are the steps it may belong to. There is more than one only while
	// background steps run, because the log doesn't say which of them it is.
	Steps []int
}

const (
	maxSteps     = 2000
	maxProcesses = 50000
)

// Log collects steps and processes from log lines. It is safe for concurrent use.
type Log struct {
	mu         sync.Mutex
	steps      []Step
	processes  map[int][]Process
	background map[string]int // running background steps by ID
	count      int
}

// New returns an empty Log.
func New() *Log {
	return &Log{processes: make(map[int][]Process), background: make(map[string]int)}
}

var (
	header       = regexp.MustCompile(`^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\dZ) ([A-Z]+) *([^\]]+)\] (.*)$`)
	processStart = regexp.MustCompile(`^Process started with process id (\d+), waiting for process exit\.`)
	backgroundID = regexp.MustCompile(`^Background step '(.*?)' (queued|completed|failed)`)
)

// Line adds one log line. The log's times are in whole seconds, so arrived, the
// time the line was read, supplies the fraction when it is close enough.
func (l *Log) Line(line string, arrived time.Time) {
	m := header.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
	if m == nil {
		return
	}
	t, err := time.Parse("2006-01-02 15:04:05Z", m[1])
	if err != nil {
		return
	}
	if d := arrived.Sub(t); d > 0 && d < time.Second {
		t = arrived
	} else if d >= time.Second && d < 2*time.Second {
		t = t.Add(time.Second - time.Millisecond)
	}
	source, msg := strings.TrimSpace(m[3]), m[4]

	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.steps) == 0 {
		l.steps = append(l.steps, Step{Name: SetupStep, Start: t})
	}
	switch source {
	case "StepsRunner":
		if name, ok := strings.CutPrefix(msg, "Processing step: DisplayName='"); ok {
			l.startStep(strings.TrimSuffix(name, "'"), t)
		} else if strings.HasPrefix(msg, "Step result:") {
			if s := &l.steps[len(l.steps)-1]; !s.Background {
				s.End = t
			}
		}
	case "BackgroundStepCoordinator":
		b := backgroundID.FindStringSubmatch(msg)
		if b == nil {
			return
		}
		if b[2] == "queued" {
			s := &l.steps[len(l.steps)-1]
			s.Background, s.End = true, time.Time{}
			l.background[b[1]] = s.Index
		} else if i, ok := l.background[b[1]]; ok {
			l.steps[i].End = t
			delete(l.background, b[1])
		}
	case "ProcessInvokerWrapper", "ProcessInvoker":
		if p := processStart.FindStringSubmatch(msg); p != nil {
			l.startProcess(p[1], t)
		}
	}
}

func (l *Log) startStep(name string, t time.Time) {
	if len(l.steps) >= maxSteps {
		return
	}
	if s := &l.steps[len(l.steps)-1]; s.End.IsZero() && !s.Background {
		s.End = t
	}
	l.steps = append(l.steps, Step{Index: len(l.steps), Name: name, Start: t})
}

func (l *Log) startProcess(id string, t time.Time) {
	pid, err := strconv.Atoi(id)
	if err != nil || l.count >= maxProcesses {
		return
	}
	l.count++
	var steps []int
	if s := l.steps[len(l.steps)-1]; !s.Background {
		steps = append(steps, s.Index)
	}
	for _, i := range l.background {
		steps = append(steps, i)
	}
	slices.Sort(steps)
	l.processes[pid] = append(l.processes[pid], Process{PID: pid, Time: t, Steps: steps})
}

// Steps returns the steps so far.
func (l *Log) Steps() []Step {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.steps)
}

// startTolerance is how far a process's start time may be from the log's. The
// log has whole seconds, and is written just after the process starts.
const startTolerance = 5 * time.Second

// Process returns the logged process with this ID that started at about this
// time. The time tells apart processes that reused an ID.
func (l *Log) Process(pid int, start time.Time) (Process, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	best, found := Process{}, false
	for _, p := range l.processes[pid] {
		if d := p.Time.Sub(start).Abs(); d <= startTolerance && (!found || d < best.Time.Sub(start).Abs()) {
			best, found = p, true
		}
	}
	return best, found
}

// At returns the steps that were running at a time.
func (l *Log) At(t time.Time) []int {
	l.mu.Lock()
	defer l.mu.Unlock()
	var steps []int
	last := -1
	for _, s := range l.steps {
		if s.Start.After(t) {
			break
		}
		if !s.Background {
			last = s.Index
		} else if s.End.IsZero() || !s.End.Before(t) {
			steps = append(steps, s.Index)
		}
	}
	if last >= 0 {
		steps = append(steps, last)
	}
	slices.Sort(steps)
	return steps
}
