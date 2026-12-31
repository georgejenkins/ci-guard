package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/server"
	"github.com/georgejenkins/ci-guard/internal/suggest"
)

// filter selects jobs that the policy server knows.
type filter struct {
	fs    *flag.FlagSet
	data  string
	since string
	match policy.Match
	names string // of events
	jobs  string // their IDs
	from  time.Time
}

func newFilter(name string, stderr io.Writer) *filter {
	f := &filter{fs: flag.NewFlagSet(name, flag.ContinueOnError)}
	f.fs.SetOutput(stderr)
	f.fs.Usage = func() { fmt.Fprint(stderr, usage) }
	f.fs.StringVar(&f.data, "data", "", "")
	f.fs.StringVar(&f.since, "since", "", "")
	f.fs.StringVar(&f.match.WorkflowRef, "workflow-ref", "", "")
	return f
}

// parse returns false and an exit code if the arguments are wrong.
func (f *filter) parse(args []string, stderr io.Writer) (ok bool, code int) {
	if err := f.fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return false, 0
	} else if err != nil {
		return false, 2
	}
	if f.names != "" {
		f.match.EventName = strings.Split(f.names, ",")
	}
	if f.jobs != "" {
		f.match.Job = strings.Split(f.jobs, ",")
	}
	if f.since != "" {
		if d, err := time.ParseDuration(f.since); err == nil {
			f.from = time.Now().Add(-d)
		} else if f.from, err = time.Parse(time.RFC3339, f.since); err != nil {
			if f.from, err = time.Parse(time.DateOnly, f.since); err != nil {
				fmt.Fprintf(stderr, "ci-guard: --since needs a duration such as 72h, or a date such as 2026-12-31\n")
				return false, 2
			}
		}
	}
	return true, 0
}

func (f *filter) matches(b *server.Binding) bool {
	return f.match.Matches(b.Identity.Job(b.JobID))
}

// read calls use with each job that has something new since the given time.
func (f *filter) read(include func(*server.Binding) bool, use func(*server.Job) error) error {
	return server.ReadJobs(f.data, f.from, include, func(j *server.Job) error {
		j.Lines = slices.DeleteFunc(j.Lines, func(l server.Line) bool { return l.Time.Before(f.from) })
		if len(j.Lines) == 0 {
			return nil
		}
		return use(j)
	})
}

func suggestPolicy(args []string, stdout, stderr io.Writer) int {
	f := newFilter("suggest", stderr)
	f.fs.StringVar(&f.match.RepositoryID, "repository-id", "", "")
	f.fs.StringVar(&f.names, "event", "", "")
	f.fs.StringVar(&f.jobs, "job", "", "")
	programs := f.fs.Bool("programs", false, "")
	if ok, code := f.parse(args, stderr); !ok {
		return code
	}
	var jobs []suggest.Job
	var match *policy.Match
	if f.data == "" {
		if f.fs.NArg() == 0 || f.match.RepositoryID+f.match.WorkflowRef+f.names+f.jobs+f.since != "" {
			fmt.Fprintf(stderr, "ci-guard: suggest needs --data with --repository-id and --workflow-ref, or only the names of reports\n\n%s", usage)
			return 2
		}
		for _, name := range f.fs.Args() {
			r, err := readReport(name)
			if err != nil {
				fmt.Fprintf(stderr, "ci-guard: %v\n", err)
				return 2
			}
			jobs = append(jobs, suggest.Job{Run: name, Time: r.Started, Events: r.Events(r.Finished)})
		}
	} else {
		if f.fs.NArg() > 0 || f.match.RepositoryID == "" || f.match.WorkflowRef == "" {
			fmt.Fprintf(stderr, "ci-guard: --data also needs --repository-id and --workflow-ref\n\n%s", usage)
			return 2
		}
		match = &f.match
		err := f.read(func(b *server.Binding) bool { return b != nil && f.matches(b) }, func(j *server.Job) error {
			id := &j.Binding.Identity
			jobs = append(jobs, suggest.Job{Run: id.RunID, Event: id.EventName, Repository: id.Repository, Time: j.Lines[0].Time, Events: j.Events()})
			return nil
		})
		if err != nil {
			fmt.Fprintf(stderr, "ci-guard: %v\n", err)
			return 2
		}
		if len(jobs) == 0 {
			fmt.Fprintf(stderr, "ci-guard: the policy server has no events of such a job\n")
			return 1
		}
	}
	text, err := suggest.Policy(match, jobs, *programs)
	if err != nil {
		fmt.Fprintf(stderr, "ci-guard: %v\n", err)
		return 2
	}
	fmt.Fprint(stdout, text)
	return 0
}

func readReport(name string) (*monitor.Report, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var r monitor.Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if r.Version != 1 {
		return nil, fmt.Errorf("%s isn't a report of a job", name)
	}
	return &r, nil
}

// eventLine is a line that the events command prints.
type eventLine struct {
	Time        time.Time `json:"time"` // when the server got it
	Repository  string    `json:"repository"`
	WorkflowRef string    `json:"workflow_ref,omitempty"`
	JobID       string    `json:"job_id,omitempty"`
	EventName   string    `json:"event_name,omitempty"`
	RunID       string    `json:"run_id"`
	RunAttempt  string    `json:"run_attempt"`
	CheckRunID  string    `json:"check_run_id"`
	// StepNames are the names of the steps that the event has numbers of.
	StepNames []string `json:"step_names,omitempty"`
	// ServerAlert is an alert that the policy server raised, with its cause.
	ServerAlert string `json:"server_alert,omitempty"`
	Detail      string `json:"detail,omitempty"`
	monitor.Event
}

func events(args []string, stdout, stderr io.Writer) int {
	f := newFilter("events", stderr)
	repository := f.fs.String("repository", "", "")
	run := f.fs.String("run", "", "")
	alerts := f.fs.Bool("alerts", false, "")
	if ok, code := f.parse(args, stderr); !ok {
		return code
	}
	if f.data == "" || f.fs.NArg() > 0 {
		fmt.Fprintf(stderr, "ci-guard: events needs --data\n\n%s", usage)
		return 2
	}
	w := bufio.NewWriter(stdout)
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	err := f.read(func(b *server.Binding) bool { return b == nil || f.matches(b) }, func(j *server.Job) error {
		return printJob(e, j, *repository, *run, f.match.WorkflowRef != "", *alerts)
	})
	if err = errors.Join(err, w.Flush()); err != nil {
		fmt.Fprintf(stderr, "ci-guard: %v\n", err)
		return 2
	}
	return 0
}

func printJob(e *json.Encoder, j *server.Job, repository, run string, bound, alerts bool) error {
	base := eventLine{CheckRunID: j.ID, RunAttempt: j.Attempt}
	if b := j.Binding; b != nil {
		id := &b.Identity
		base.Repository, base.WorkflowRef, base.JobID, base.EventName, base.RunID = id.Repository, id.WorkflowRef, b.JobID, id.EventName, id.RunID
	} else if base.Repository, base.RunID = j.Lines[0].Repository, j.Lines[0].Run; bound {
		return nil
	}
	if (repository != "" && !strings.EqualFold(repository, base.Repository)) || (run != "" && run != base.RunID) {
		return nil
	}
	names := make(map[int]string)
	latest := make(map[string]time.Time)
	for _, l := range j.Lines {
		for _, ev := range l.Events {
			latest[ev.ID] = l.Time
			if ev.Step != nil {
				names[ev.Step.Index] = ev.Step.Name
			}
		}
		if l.Alert != "" {
			line := base
			line.Time, line.ServerAlert, line.Detail = l.Time, l.Alert, l.Detail
			if err := e.Encode(line); err != nil {
				return err
			}
		}
	}
	for _, ev := range j.Events() {
		if alerts && ev.Alert == nil {
			continue
		}
		line := base
		line.Time, line.Event = latest[ev.ID], ev
		for _, s := range ev.Steps() {
			if n := names[s]; n != "" {
				line.StepNames = append(line.StepNames, n)
			}
		}
		if err := e.Encode(line); err != nil {
			return err
		}
	}
	return nil
}
