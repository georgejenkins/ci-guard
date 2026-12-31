package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/server"
)

const workflow = "example-org/api/.github/workflows/build.yml@"

// history fills a data folder as the policy server does.
func history(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	h, err := server.OpenHistory(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := server.OpenStore(filepath.Join(dir, "bindings"))
	if err != nil {
		t.Fatal(err)
	}
	event := func(n int, e monitor.Event) monitor.Event {
		e.ID = fmt.Sprintf("%016x", n)
		return e
	}
	origin := monitor.ReportOrigin{Steps: []int{1}, Source: monitor.SourceStep, Program: "/usr/bin/npm"}
	for i, j := range []struct{ ref, event, repository, host string }{
		{"refs/heads/main", "push", "1", "registry.npmjs.org"},
		{"refs/heads/main", "issue_comment", "1", "comment.example.com"},
		{"refs/pull/3/merge", "pull_request", "1", "pull.example.com"},
		{"refs/heads/main", "push", "2", "other.example.com"},
	} {
		id := server.Identity{CheckRunID: strconv.Itoa(100 + i), RunID: strconv.Itoa(200 + i), RunAttempt: "1", Repository: "example-org/api", RepositoryID: j.repository, WorkflowRef: workflow + j.ref, EventName: j.event}
		b := &server.Binding{Identity: id, JobID: "job" + strconv.Itoa(i)}
		if _, _, err := store.Create(b); err != nil {
			t.Fatal(err)
		}
		if _, _, err := h.Add(b, &api.EventsReport{Number: 1, Events: []monitor.Event{
			event(1, monitor.Event{Step: &monitor.ReportStep{Index: 1, Name: "Run npm ci"}}),
			event(2, monitor.Event{Connection: &monitor.ReportConnection{ReportOrigin: origin, Protocol: "tcp", Address: "1.1.1.1", Port: 443, Hosts: []string{j.host}, Count: 1}}),
			event(3, monitor.Event{Alert: &monitor.ReportAlert{ReportOrigin: origin, Name: policy.AlertEBPF, Count: 1}}),
		}}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSuggest(t *testing.T) {
	dir := history(t)
	base := []string{"suggest", "--data", dir, "--repository-id", "1", "--workflow-ref"}
	for _, tt := range []struct {
		name  string
		args  []string
		code  int
		want  string
		hosts string
	}{
		{"all", append(base, workflow+"refs/heads/main"), 0, "Started by: issue_comment (1), push (1).", "comment.example.com registry.npmjs.org"},
		{"one event", append(base, workflow+"refs/heads/main", "--event", "push,schedule"), 0, "event_name: [push, schedule]", "registry.npmjs.org"},
		{"one job", append(base, workflow+"refs/heads/main", "--job", "job1,job2"), 0, "job: [job1, job2]", "comment.example.com"},
		{"pull requests", append(base, workflow+"refs/pull/*", "--since", "1h"), 0, "", "pull.example.com"},
		{"none", append(base, workflow+"refs/heads/main", "--since", "2999-01-01"), 1, "no events of such a job", ""},
		{"no workflow", base[:len(base)-1], 2, "also needs --repository-id and --workflow-ref", ""},
		{"bad time", append(base, "x", "--since", "yesterday"), 2, "--since needs", ""},
		{"nothing", []string{"suggest"}, 2, "or only the names of reports", ""},
		{"not a report", []string{"suggest", "main.go"}, 2, "main.go", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out, errs bytes.Buffer
			if code := run(tt.args, &out, &errs); code != tt.code {
				t.Errorf("exit code %d: %s", code, errs.String())
			}
			if !strings.Contains(out.String()+errs.String(), tt.want) {
				t.Errorf("%q is missing from:\n%s%s", tt.want, out.String(), errs.String())
			}
			if tt.code == 0 {
				p, problems := policy.Parse(out.Bytes(), policy.Central)
				if p == nil || len(problems) > 0 || strings.Join(*p.DNS, " ") != tt.hosts {
					t.Errorf("got %+v, %v from:\n%s", p, problems, out.String())
				}
			}
		})
	}

	var list bytes.Buffer
	if code := run(append(base, workflow+"refs/heads/main", "--programs"), &list, &list); code != 0 || !strings.Contains(list.String(), "No programs were recorded") {
		t.Errorf("--programs: exit code %d:\n%s", code, list.String())
	}

	// Without a server, from the reports that jobs left behind.
	r := monitor.Report{Version: 1, Started: time.Now(), Finished: time.Now().Add(time.Minute), Connections: []monitor.ReportConnection{{
		ReportOrigin: monitor.ReportOrigin{Source: monitor.SourceStep}, Protocol: "tcp", Address: "1.1.1.1", Port: 443, Hosts: []string{"pypi.org"}, First: time.Now(),
	}}}
	data, _ := json.Marshal(r)
	name := filepath.Join(t.TempDir(), "report.json")
	os.WriteFile(name, data, 0o600)
	var out bytes.Buffer
	if code := run([]string{"suggest", name}, &out, &out); code != 0 || !strings.Contains(out.String(), "  - pypi.org #") || strings.Contains(out.String(), "match:") {
		t.Errorf("exit code %d:\n%s", code, out.String())
	}
}

func TestEvents(t *testing.T) {
	dir := history(t)
	var bin bytes.Buffer
	for _, tt := range []struct {
		name string
		args []string
		want int
	}{
		{"all", nil, 12},
		{"alerts", []string{"--alerts"}, 4},
		{"one run", []string{"--run", "202", "--alerts"}, 1},
		{"a workflow", []string{"--workflow-ref", workflow + "refs/heads/main", "--alerts"}, 3},
		{"a repository", []string{"--repository", "example-org/other"}, 0},
		{"later", []string{"--since", "2999-01-01"}, 0},
	} {
		var out bytes.Buffer
		if code := run(append([]string{"events", "--data", dir}, tt.args...), &out, &bin); code != 0 {
			t.Fatalf("%s: exit code %d: %s", tt.name, code, bin.String())
		}
		if got := strings.Count(out.String(), "\n"); got != tt.want {
			t.Errorf("%s: %d lines, want %d:\n%s", tt.name, got, tt.want, out.String())
		}
		for line := range strings.Lines(out.String()) {
			var e struct {
				Repository, ID string
				RunID          string   `json:"run_id"`
				StepNames      []string `json:"step_names"`
			}
			if err := json.Unmarshal([]byte(line), &e); err != nil || e.Repository != "example-org/api" || e.ID == "" || e.RunID == "" || len(e.StepNames) != 1 {
				t.Errorf("%v: %s", err, line)
			}
		}
	}
	if code := run([]string{"events"}, &bin, &bin); code != 2 {
		t.Errorf("no folder: exit code %d", code)
	}
}
