package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

func (a *agent) events(t *testing.T, r *api.EventsReport, purpose api.Purpose) (int, *api.EventsResponse) {
	t.Helper()
	r.Job = a.job
	body, _ := json.Marshal(r)
	req, _ := http.NewRequest("POST", a.f.http.URL+api.EventsPath, bytes.NewReader(body))
	req.Header.Set(api.SignatureHeader, api.Sign(a.key, purpose, body))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out := new(api.EventsResponse)
	json.NewDecoder(res.Body).Decode(out)
	return res.StatusCode, out
}

func gap(n int, text string) monitor.Event {
	return monitor.Event{ID: fmt.Sprintf("%016x", n), Gap: text}
}

func alert(n int, name string) monitor.Event {
	return monitor.Event{ID: fmt.Sprintf("%016x", n), Alert: &monitor.ReportAlert{Name: name, Count: 1}}
}

func (f *fixture) jobs(t *testing.T) []*Job {
	t.Helper()
	var list []*Job
	if err := ReadJobs(f.data, time.Time{}, func(*Binding) bool { return true }, func(j *Job) error { list = append(list, j); return nil }); err != nil {
		t.Fatal(err)
	}
	return list
}

func TestEvents(t *testing.T) {
	f := newFixture(t)
	a := f.agent(t, nil)
	first := &api.EventsReport{Number: 1, Events: []monitor.Event{gap(1, "one"), gap(2, "two"), {ID: "../x", Gap: "bad ID"}, {ID: "0000000000000003"}}, Destinations: []string{"a.example.com", "bad\nname"}}
	if code, res := a.events(t, first, api.PurposeEvents); code != 200 || res.Full || !reflect.DeepEqual(res.Baseline, &monitor.Baseline{Needed: neededRuns}) {
		t.Fatalf("got %d %+v", code, res)
	}
	if code, _ := a.events(t, first, api.PurposeHealth); code != 403 {
		t.Errorf("signed for something else: %d", code)
	}
	// The agent sends a report again if it got no answer, even after a restart.
	a.events(t, first, api.PurposeEvents)
	f.open(t)
	a.events(t, first, api.PurposeEvents)
	a.events(t, &api.EventsReport{Number: 2, Events: []monitor.Event{gap(1, "changed"), alert(4, policy.AlertEBPF)}, Last: true}, api.PurposeEvents)
	list := f.jobs(t)
	if len(list) != 1 || len(list[0].Lines) != 2 || list[0].Binding.Identity.Repository != "example-org/api" || !slices.Equal(list[0].Lines[0].Destinations, []string{"a.example.com"}) || !list[0].Lines[1].Last {
		t.Fatalf("got %+v", list)
	}
	if got, want := list[0].Events(), []monitor.Event{gap(1, "changed"), gap(2, "two"), alert(4, policy.AlertEBPF)}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	// Nothing is lost if the last line was cut off.
	name := f.server.History.file(a.job)
	file, _ := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0)
	file.WriteString("\n{\"time\":\"20")
	file.Close()
	f.open(t)
	a.events(t, &api.EventsReport{Number: 3, Events: []monitor.Event{gap(5, "after")}}, api.PurposeEvents)
	if lines := f.jobs(t)[0].Lines; len(lines) != 3 || lines[2].Number != 3 {
		t.Errorf("got %+v", lines)
	}
}

func TestServerAlertsAreKept(t *testing.T) {
	f := newFixture(t)
	f.event(t, "in_progress", nil)
	f.check(t, time.Hour, AlertMissing)
	list := f.jobs(t)
	if len(list) != 1 || list[0].Binding != nil || len(list[0].Lines) != 1 {
		t.Fatalf("got %+v", list)
	}
	if l := list[0].Lines[0]; l.Alert != AlertMissing || l.Repository != "example-org/api" || l.Run != "9001" || l.Detail == "" {
		t.Errorf("got %+v", l)
	}
}

// A job can't use up the server's disk, or hide an alert behind other events.
func TestEventLimit(t *testing.T) {
	h, err := OpenHistory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := &Binding{Identity: Identity{CheckRunID: "1", RunAttempt: "1", RunID: "2", WorkflowRef: "o/r/.github/workflows/a.yml@refs/heads/main"}}
	long, full := strings.Repeat("x", 5000), 0
	for n := range 60 {
		r := &api.EventsReport{Number: int64(n + 1), Events: []monitor.Event{alert(n, "a"+strconv.Itoa(n))}}
		for i := range 900 {
			r.Events = append(r.Events, gap(1000*(n+1)+i, long))
		}
		res, _, err := h.Add(b, r, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if res.Full {
			full++
		}
	}
	info, err := os.Stat(h.file("1-1"))
	if err != nil || info.Size() > maxJobEvents+alertReserve || info.Size() < maxJobEvents/2 || full < 40 {
		t.Errorf("%d bytes, full %d times, %v", info.Size(), full, err)
	}
	lines, _ := readLines(h.file("1-1"))
	if len(lines) != 60 || lines[59].Events[0].Alert.Name != "a59" || len(lines[0].Events[1].Gap) != 1000 {
		t.Errorf("%d lines", len(lines))
	}
}

func TestBaseline(t *testing.T) {
	h, err := OpenHistory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const file = "example-org/api/.github/workflows/build.yml"
	now, check := time.Now(), 0
	// job runs one job and returns what is new in it.
	job := func(run int, ref, event, base string, destinations ...string) *monitor.Baseline {
		t.Helper()
		check++
		b := &Binding{Identity: Identity{CheckRunID: strconv.Itoa(check), RunID: strconv.Itoa(run), RunAttempt: "1", RepositoryID: "1", WorkflowRef: file + "@" + ref, EventName: event, BaseRef: base}}
		res, _, err := h.Add(b, &api.EventsReport{Number: 1, Destinations: destinations}, now)
		if err != nil {
			t.Fatal(err)
		}
		if res, _, err = h.Add(b, &api.EventsReport{Number: 2, Last: true}, now); err != nil {
			t.Fatal(err)
		}
		return res.Baseline
	}
	expect := func(what string, got *monitor.Baseline, runs int, want ...string) {
		t.Helper()
		if got.Runs != runs || !slices.Equal(got.New, want) {
			t.Errorf("%s: got %+v, want %d runs and %q", what, got, runs, want)
		}
	}
	const main, pull = "refs/heads/main", "refs/pull/7/merge"
	for run := range neededRuns {
		expect("learning", job(run, main, "push", "", "a.example.com", "b.example.com"), run)
	}
	// Two jobs of one run.
	expect("a job", job(10, main, "push", "", "a.example.com", "new.example.com"), 5, "new.example.com")
	expect("another job", job(10, main, "push", "", "new.example.com"), 5, "new.example.com")
	expect("the next run", job(11, main, "schedule", "", "new.example.com"), 6)
	// What others can cause teaches nothing.
	expect("a pull request", job(12, pull, "pull_request", "main", "a.example.com", "pr.example.com"), 7, "pr.example.com")
	expect("the same again", job(13, pull, "pull_request", "main", "pr.example.com"), 7, "pr.example.com")
	expect("a comment", job(14, main, "issue_comment", "", "comment.example.com"), 7, "comment.example.com")
	expect("a push after that", job(15, main, "push", "", "comment.example.com", "pr.example.com"), 7, "comment.example.com", "pr.example.com")
	// Other branches, workflows and repositories are separate, but tags aren't.
	expect("a branch", job(16, "refs/heads/topic", "push", "", "z.example.com"), 0)
	for run := range neededRuns {
		job(20+run, "refs/tags/v"+strconv.Itoa(run), "push", "", "a.example.com")
	}
	expect("a tag", job(30, "refs/tags/v9", "push", "", "a.example.com", "tag.example.com"), 5, "tag.example.com")

	// What wasn't used for a long time is forgotten.
	now = now.Add(keep / 2)
	job(40, main, "push", "", "a.example.com")
	now = now.Add(keep/2 + 48*time.Hour)
	expect("much later", job(41, main, "push", "", "a.example.com"), 9)
	expect("even later", job(42, main, "push", "", "b.example.com"), 10, "b.example.com")

	// The number of new destinations is limited, and so is their total.
	var many []string
	for i := range maxNames + 10 {
		many = append(many, fmt.Sprintf("n%d.example.com", i))
	}
	if got := job(43, main, "push", "", many...); len(got.New) != maxNew {
		t.Errorf("%d new destinations", len(got.New))
	}
	files, _ := filepath.Glob(filepath.Join(h.baselines, "*.json"))
	for _, name := range files {
		var b baseline
		data, _ := os.ReadFile(name)
		if err := json.Unmarshal(data, &b); err != nil || len(b.Destinations) > maxNames || len(b.Runs) > maxRuns {
			t.Errorf("%s: %d destinations, %d runs, %v", b.WorkflowRef, len(b.Destinations), len(b.Runs), err)
		}
	}
	if len(files) != 3 {
		t.Errorf("%d baselines", len(files))
	}
	if err := h.Prune(time.Now().Add(keep + time.Hour)); err != nil {
		t.Fatal(err)
	}
	if files, _ := filepath.Glob(filepath.Join(h.dir, "..", "*", "*.json*")); len(files) != 0 {
		t.Errorf("left: %q", files)
	}
}

// Runs that didn't tell their programs, because their agent is older, don't
// count for the baseline of programs.
func TestProgramBaseline(t *testing.T) {
	h, err := OpenHistory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	job := func(run int, event string, programs ...string) *monitor.Baseline {
		t.Helper()
		b := &Binding{Identity: Identity{CheckRunID: strconv.Itoa(run), RunID: strconv.Itoa(run), RunAttempt: "1", RepositoryID: "1", WorkflowRef: "example-org/api/.github/workflows/build.yml@refs/heads/main", EventName: event}}
		res, _, err := h.Add(b, &api.EventsReport{Number: 1, Destinations: []string{"a.example.com"}, Programs: programs, Last: true}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return res.Baseline
	}
	for run := range neededRuns + 1 {
		job(run, "push")
	}
	if got := job(10, "push", "/usr/bin/bash"); got.Runs != 6 || got.ProgramRuns != 0 || len(got.NewPrograms) != 0 {
		t.Errorf("got %+v", got)
	}
	for run := range neededRuns - 1 {
		job(20+run, "push", "/usr/bin/bash", "container:/bin/sh", "/tmp/a\nb", "", strings.Repeat("x", 2000))
	}
	job(29, "pull_request", "/usr/bin/evil")
	// Where the runner keeps its Node.js depends on the VM.
	got := job(30, "push", "/usr/bin/bash", "container:/bin/sh", "/bin/sh", "/usr/bin/evil", "/tmp/a\nb", "/opt/runner-cache/externals/node*/bin/node", "/home/runner/actions-runner/cached/*/externals/node*/bin/node")
	if want := []string{"/bin/sh", "/usr/bin/evil"}; got.ProgramRuns != neededRuns || !slices.Equal(got.NewPrograms, want) {
		t.Errorf("got %+v", got)
	}
}

func TestNewNamesAreLogged(t *testing.T) {
	f := newFixture(t)
	f.gh.commit = "expects"
	f.gh.files["settings.yml"] = "version: 1\nexpected_alerts: [{alert: new-destination, detail: \"*.example.net\", reason: a mirror}]\n"
	if err := f.server.Policies.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	a := f.agent(t, nil)
	id := &f.jobsBinding(t, a.job).Identity
	for run := range neededRuns {
		other := *id
		other.RunID = strconv.Itoa(run)
		if _, err := f.server.History.compare(&other, []string{"a.example.com"}, []string{"/usr/bin/bash"}, true, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	f.alerts()
	for n := range 3 {
		_, res := a.events(t, &api.EventsReport{Number: int64(n + 1), Destinations: []string{"a.example.com", "evil.example", "m.example.net"}, Programs: []string{"/usr/bin/bash", "/tmp/evil"}}, api.PurposeEvents)
		if !slices.Equal(res.Baseline.New, []string{"evil.example", "m.example.net"}) || !slices.Equal(res.Baseline.NewPrograms, []string{"/tmp/evil"}) {
			t.Errorf("got %+v", res.Baseline)
		}
	}
	if logs := f.logs.String(); strings.Count(logs, "detail=evil.example") != 1 || strings.Count(logs, "detail=/tmp/evil") != 1 || strings.Contains(logs, "detail=m.example.net") {
		t.Errorf("log: %s", logs)
	}
	if got := f.alerts(); !slices.Equal(got, []string{policy.AlertNewDestination, policy.AlertNewProgram}) {
		t.Errorf("got %q", got)
	}
}

func (f *fixture) jobsBinding(t *testing.T, job string) *Binding {
	t.Helper()
	id, attempt, _ := strings.Cut(job, "-")
	b, err := f.server.Store.Get(id, attempt)
	if err != nil || b == nil {
		t.Fatal(err)
	}
	return b
}
