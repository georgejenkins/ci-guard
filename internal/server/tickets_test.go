package server

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

const (
	identify = "example-org/ci-guard/.github/workflows/identify.yml"
	workflow = `
on: push
jobs:
  guard:
    uses: example-org/ci-guard/.github/workflows/identify.yml@0123456789abcdef0123456789abcdef01234567
  build:
    runs-on: ubuntu-24.04
  publish:
    runs-on: ubuntu-24.04
  test:
    strategy: {matrix: "${{ fromJSON(needs.guard.outputs.x) }}"}
  scan:
    uses: example-org/shared/.github/workflows/scan.yml@main
  ../../x: {}
`
)

// guarded returns a server that gives tickets.
func guarded(t *testing.T) *fixture {
	f := newFixture(t)
	f.server.IdentifyWorkflow = identify
	f.gh.workflow = workflow
	return f
}

// guardClaims is what the guard job's token says that differs from another job's.
func guardClaims(change map[string]any) map[string]any {
	c := map[string]any{"job_workflow_ref": identify + "@0123456789abcdef0123456789abcdef01234567"}
	for k, v := range change {
		c[k] = v
	}
	return c
}

func (f *fixture) tickets(t *testing.T, token string) (code int, tickets map[string]string, bad *api.ErrorResponse) {
	t.Helper()
	req, _ := http.NewRequest("POST", f.http.URL+api.TicketsPath, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	bad = new(api.ErrorResponse)
	if res.StatusCode == 200 {
		err = json.Unmarshal(data, &tickets)
	} else {
		err = json.Unmarshal(data, bad)
	}
	if err != nil {
		t.Fatalf("got %d %s", res.StatusCode, data)
	}
	return res.StatusCode, tickets, bad
}

// running makes GitHub show a job of the run as running.
func (f *fixture) running(id, attempt int) {
	f.gh.mu.Lock()
	defer f.gh.mu.Unlock()
	f.gh.job = map[string]any{"id": id, "run_id": 9001, "run_attempt": attempt, "status": "in_progress"}
}

func TestTickets(t *testing.T) {
	f := guarded(t)
	guard := f.is.token(guardClaims(nil))
	code, tickets, bad := f.tickets(t, guard)
	if code != 200 {
		t.Fatalf("got %d %+v", code, bad)
	}
	var ids []string
	for id, ticket := range tickets {
		ids = append(ids, id)
		if !strings.HasPrefix(ticket, "5001-1-") || len(ticket) < 30 || strings.Count(strings.Join(mapValues(tickets), " "), ticket) != 1 {
			t.Errorf("the ticket of %s is %q", id, ticket)
		}
	}
	if slices.Sort(ids); !reflect.DeepEqual(ids, []string{"build", "publish", "scan", "test"}) {
		t.Errorf("there are tickets for %q", ids)
	}
	// The guard job may not get the answer and ask again.
	f.open(t)
	if code, again, _ := f.tickets(t, guard); code != 200 || !reflect.DeepEqual(again, tickets) {
		t.Errorf("the second answer is %d %v, not %v", code, again, tickets)
	}

	ask := func(job, id, attempt, key, jobID string) (int, *api.BindResponse, *api.ErrorResponse) {
		t.Helper()
		f.jobID = jobID
		return f.ask(t, api.TicketScheme+" "+tickets[job], api.BindRequest{Key: key, CheckRunID: id, RunAttempt: attempt})
	}
	key := agentKey(t)
	f.running(5002, 1)
	for range 2 {
		code, got, bad := ask("build", "5002", "1", key, "build")
		if code != 200 || got.Name != "build.yml" || got.Key != key || got.Job != "5002-1" {
			t.Fatalf("got %d %+v %+v", code, got, bad)
		}
	}
	b, err := f.server.Store.Get("5002", "1")
	want := Identity{"5002", "9001", "1", "example-org/api", "456789", ownerID, mainRef, mainSHA, mainRef, "push", "", ""}
	if err != nil || b.Identity != want || b.JobID != "build" || !b.Ticket {
		t.Errorf("bound %+v, %v", b, err)
	}

	// Jobs that run again use the ticket of an earlier attempt.
	f.running(5102, 2)
	if code, _, bad := ask("build", "5102", "2", agentKey(t), "build"); code != 200 {
		t.Errorf("second attempt: got %d %+v", code, bad)
	}
	// Each copy of a job has its own policy.
	for _, id := range []int{5003, 5004} {
		f.running(id, 1)
		if code, _, bad := ask("test", idString(id), "1", agentKey(t), "test"); code != 200 {
			t.Errorf("copy %d: got %d %+v", id, code, bad)
		}
	}
	// The jobs of a reusable workflow say their own ID.
	f.running(5005, 1)
	if code, _, bad := ask("scan", "5005", "1", agentKey(t), "trivy"); code != 200 {
		t.Errorf("reusable workflow: got %d %+v", code, bad)
	}
	if b, err := f.server.Store.Get("5005", "1"); err != nil || b.JobID != "trivy" || b.Identity.JobWorkflowRef != "" {
		t.Errorf("reusable workflow: bound %+v, %v", b, err)
	}
}

func idString(id int) string {
	data, _ := json.Marshal(id)
	return string(data)
}

func mapValues(m map[string]string) (list []string) {
	for _, v := range m {
		list = append(list, v)
	}
	return list
}

func TestTicketRefusals(t *testing.T) {
	f := guarded(t)
	_, tickets, _ := f.tickets(t, f.is.token(guardClaims(nil)))
	key := agentKey(t)
	build := tickets["build"]
	for _, tt := range []struct {
		name, ticket, id, attempt, jobID string
		job                              map[string]any
		code                             int
		retry                            bool
	}{
		{"wrong ticket", build[:len(build)-1] + "!", "5002", "1", "build", nil, 401, false},
		{"another guard job", "5009" + build[4:], "5002", "1", "build", nil, 401, false},
		{"a path", "../tickets/5001-1-x", "5002", "1", "build", nil, 401, false},
		{"no ticket", "", "5002", "1", "build", nil, 401, false},
		{"no check run", build, "", "1", "build", nil, 400, false},
		{"bad attempt", build, "5002", "../1", "build", nil, 400, false},
		{"another job's ticket", tickets["publish"], "5002", "1", "build", nil, 403, false},
		{"job not found yet", build, "5002", "1", "build", nil, 503, true},
		{"job of another run", build, "5002", "1", "build", map[string]any{"id": 5002, "run_id": 9002, "run_attempt": 1, "status": "in_progress"}, 403, false},
		{"job finished", build, "5002", "1", "build", map[string]any{"id": 5002, "run_id": 9001, "run_attempt": 1, "status": "completed"}, 403, false},
	} {
		f.gh.mu.Lock()
		f.gh.job = tt.job
		f.gh.mu.Unlock()
		f.jobID = tt.jobID
		code, _, bad := f.ask(t, api.TicketScheme+" "+tt.ticket, api.BindRequest{Key: key, CheckRunID: tt.id, RunAttempt: tt.attempt})
		if code != tt.code || bad.Retry != tt.retry || bad.Error == "" {
			t.Errorf("%s: got %d %+v", tt.name, code, bad)
		}
		if b, _ := f.server.Store.Get("5002", "1"); b != nil {
			t.Fatalf("%s: a policy was bound", tt.name)
		}
	}
	// None of them used the ticket up.
	f.running(5002, 1)
	if code, _, bad := f.ask(t, api.TicketScheme+" "+build, api.BindRequest{Key: key, CheckRunID: "5002", RunAttempt: "1"}); code != 200 {
		t.Errorf("got %d %+v", code, bad)
	}
	if strings.Contains(f.logs.String(), build[7:]) {
		t.Error("a ticket was logged")
	}
}

// Every step of a run can read the run's tickets, and say that it is in any job.
func TestStolenTickets(t *testing.T) {
	f := guarded(t)
	f.gh.files = map[string]string{
		"loose.yml":   strings.Replace(monitorPolicy, "main}", "main, job: [test]}", 1),
		"publish.yml": strings.Replace(strings.Replace(monitorPolicy, "monitor", "enforce", 1), "main}", "main, job: [publish]}", 1),
	}
	f.gh.commit = "c2"
	if err := f.server.Policies.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, tickets, _ := f.tickets(t, f.is.token(guardClaims(nil)))
	ask := func(job, id, key, jobID string) (int, string) {
		t.Helper()
		f.jobID = jobID
		code, _, bad := f.ask(t, api.TicketScheme+" "+tickets[job], api.BindRequest{Key: key, CheckRunID: id, RunAttempt: "1"})
		return code, bad.Error
	}
	// A thief before the agent: the agent must not get the looser policy, whether
	// it has a ticket or a token.
	f.running(5002, 1)
	if code, _ := ask("test", "5002", agentKey(t), ""); code != 200 {
		t.Fatalf("got %d", code)
	}
	f.alerts()
	if code, why := ask("publish", "5002", agentKey(t), "publish"); code != 409 || !strings.Contains(why, "something else") {
		t.Errorf("an agent with a ticket: got %d %s", code, why)
	}
	f.jobID = "publish"
	if code, _, bad := f.bind(t, f.is.token(map[string]any{"check_run_id": "5002"}), agentKey(t)); code != 409 {
		t.Errorf("an agent with a token: got %d %+v", code, bad)
	}
	if got := f.alerts(); !reflect.DeepEqual(got, []string{AlertReused}) {
		t.Errorf("alerts %q", got)
	}

	// A thief after the agent gets nothing, and the job goes on.
	key := agentKey(t)
	f.running(5003, 1)
	if code, _ := ask("publish", "5003", key, "publish"); code != 200 {
		t.Fatalf("got %d", code)
	}
	if code, why := ask("publish", "5003", agentKey(t), "publish"); code != 409 {
		t.Errorf("got %d %s", code, why)
	}
	if code, why := ask("publish", "5003", key, "publish"); code != 200 {
		t.Errorf("got %d %s", code, why)
	}
	if got := f.alerts(); !reflect.DeepEqual(got, []string{AlertReused}) {
		t.Errorf("alerts %q", got)
	}
	f.check(t, time.Second)

	// A ticket for one job doesn't work for a second one.
	f.running(5004, 1)
	if code, why := ask("publish", "5004", agentKey(t), "publish"); code != 409 || !strings.Contains(why, "another job") {
		t.Errorf("got %d %s", code, why)
	}
	if b, _ := f.server.Store.Get("5004", "1"); b != nil {
		t.Errorf("bound %+v", b)
	}
	// The alerts are kept with the job's events.
	data, err := os.ReadFile(f.server.History.file("5003-1"))
	if err != nil || strings.Count(string(data), AlertReused) != 1 {
		t.Errorf("kept %s, %v", data, err)
	}
}

func TestOneJobForEachTicket(t *testing.T) {
	f := guarded(t)
	_, tickets, _ := f.tickets(t, f.is.token(guardClaims(nil)))
	g, job, err := f.server.Tickets.find(tickets["build"])
	if err != nil || job != "build" {
		t.Fatal(job, err)
	}
	holders := make(chan string, 20)
	var wg sync.WaitGroup
	for i := range cap(holders) {
		wg.Go(func() {
			first, err := f.server.Tickets.use(g, "build", &Identity{CheckRunID: idString(6000 + i), RunAttempt: "1"})
			if err != nil {
				t.Error(err)
			}
			holders <- first
		})
	}
	wg.Wait()
	close(holders)
	first := <-holders
	for h := range holders {
		if h != first {
			t.Errorf("both %s and %s have the ticket", first, h)
		}
	}
	old := time.Now().Add(-keep - time.Hour)
	entries, _ := os.ReadDir(filepath.Join(f.data, "tickets"))
	for _, e := range entries {
		os.Chtimes(filepath.Join(f.data, "tickets", e.Name()), old, old)
	}
	if err := f.server.Tickets.Prune(time.Now()); err != nil || len(entries) != 2 {
		t.Errorf("%d files, %v", len(entries), err)
	}
	if g, _, _ := f.server.Tickets.find(tickets["build"]); g != nil {
		t.Error("an old ticket still works")
	}
}

func TestWhoGetsTickets(t *testing.T) {
	f := guarded(t)
	token := f.is.token(guardClaims(nil))
	for _, tt := range []struct {
		name   string
		token  string
		change func()
		code   int
		want   string
	}{
		{"not a token", "a.b.c", nil, 401, "identity token"},
		{"another workflow", f.is.token(nil), nil, 403, "only a job of " + identify},
		{"a similar workflow", f.is.token(map[string]any{"job_workflow_ref": "evil/" + identify + "@main"}), nil, 403, "only a job of"},
		{"no commit", f.is.token(guardClaims(map[string]any{"workflow_sha": "main"})), nil, 403, "which workflow file"},
		{"not a workflow file", f.is.token(guardClaims(map[string]any{"workflow_ref": "example-org/../x"})), nil, 403, "which workflow file"},
		{"another commit", f.is.token(guardClaims(map[string]any{"workflow_sha": strings.Repeat("b", 40)})), nil, 403, "can't be found"},
		{"invalid file", token, func() { f.gh.workflow = "jobs: [" }, 422, "can't be understood"},
		{"GitHub down", token, func() { f.gh.down = true }, 503, "GitHub hasn't confirmed"},
		{"job finished", token, func() { f.gh.down, f.gh.job["status"] = false, "completed" }, 403, "has finished"},
		{"no tickets at all", token, func() { f.server.IdentifyWorkflow = "" }, 403, "without --identify-workflow"},
	} {
		if tt.change != nil {
			f.gh.mu.Lock()
			tt.change()
			f.gh.mu.Unlock()
		}
		code, got, bad := f.tickets(t, tt.token)
		if code != tt.code || !strings.Contains(bad.Error, tt.want) || got != nil || bad.Retry != (code >= 500) {
			t.Errorf("%s: got %d %v %+v", tt.name, code, got, bad)
		}
	}
	if entries, _ := os.ReadDir(filepath.Join(f.data, "tickets")); len(entries) != 0 {
		t.Errorf("%d files are left", len(entries))
	}
}

// A guard job has no agent.
func TestGuardJobIsNotMissing(t *testing.T) {
	f := guarded(t)
	f.gh.run = map[string]any{
		"event": "push", "path": ".github/workflows/build.yml", "head_branch": "main",
		"head_repository": map[string]any{"full_name": "example-org/api"}, "repository": map[string]any{"full_name": "example-org/api"},
	}
	if code := f.event(t, "in_progress", nil); code != 204 {
		t.Fatal(code)
	}
	if code, _, bad := f.tickets(t, f.is.token(guardClaims(nil))); code != 200 {
		t.Fatalf("got %d %+v", code, bad)
	}
	f.event(t, "completed", nil)
	f.check(t, checkInLimit+time.Second)
	// One that got no tickets is like any other job.
	another := func(e map[string]any) { e["workflow_job"].(map[string]any)["id"] = 5008 }
	f.event(t, "completed", another)
	f.check(t, time.Second, AlertMissing)
	if n := len(f.server.Watch.jobs); n != 0 {
		t.Errorf("%d jobs are still watched", n)
	}
}

func TestWorkflowNames(t *testing.T) {
	for name, want := range map[string]bool{
		identify:                               true,
		"o/r/.github/workflows/my build.yaml":  true,
		"o/../.github/workflows/build.yml":     false,
		"o/r/.github/workflows/a/build.yml":    false,
		"o/r/.github/workflows/build.yml@main": false,
		"o/r/build.yml":                        false,
		"./.github/workflows/build.yml":        false,
		"":                                     false,
	} {
		if got := IsWorkflowFile(name); got != want {
			t.Errorf("%q: got %v", name, got)
		}
	}
	jobs, err := policy.WorkflowJobs([]byte(workflow))
	if err != nil || len(jobs) != 5 || !jobs["test"].Matrix || jobs["build"] != (policy.WorkflowJob{}) || jobs["scan"].Uses == "" {
		t.Errorf("got %+v, %v", jobs, err)
	}
}
