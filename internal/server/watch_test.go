package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/georgejenkins/musical-spork/internal/api"
	"github.com/georgejenkins/musical-spork/internal/policy"
)

const eventSecret = "an example of a secret"

// agent is a job's agent, as the server sees it.
type agent struct {
	f   *fixture
	key ed25519.PrivateKey
	job string
}

func (f *fixture) agent(t *testing.T, change map[string]any) *agent {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	code, b, bad := f.bind(t, f.is.token(change), base64.StdEncoding.EncodeToString(pub))
	if code != 200 {
		t.Fatalf("got %d %+v", code, bad)
	}
	return &agent{f, key, b.Job}
}

func (a *agent) report(t *testing.T, number int64, working bool, alerts map[string]int) int {
	t.Helper()
	body, _ := json.Marshal(api.HealthReport{Job: a.job, Number: number, Working: working, Alerts: alerts})
	return a.f.post(t, api.HealthPath, body, api.SignatureHeader, api.Sign(a.key, api.PurposeHealth, body), "")
}

func (f *fixture) post(t *testing.T, path string, body []byte, header, value, kind string) int {
	t.Helper()
	req, _ := http.NewRequest("POST", f.http.URL+path, bytes.NewReader(body))
	req.Header.Set(header, value)
	req.Header.Set("X-GitHub-Event", kind)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func (f *fixture) event(t *testing.T, action string, change func(e map[string]any)) int {
	t.Helper()
	e := map[string]any{
		"action":       action,
		"workflow_job": map[string]any{"id": 5001, "run_id": 9001, "run_attempt": 1, "conclusion": "success", "runner_name": "GitHub Actions 1"},
		"repository":   map[string]any{"id": 456789, "full_name": "example-org/api", "owner": map[string]any{"id": 77}},
	}
	if change != nil {
		change(e)
	}
	body, _ := json.Marshal(e)
	return f.post(t, WebhookPath, body, "X-Hub-Signature-256", signEvent(eventSecret, body), "workflow_job")
}

func signEvent(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// alerts returns the names of the alerts in the log, and empties it.
func (f *fixture) alerts() (list []string) {
	for line := range strings.Lines(f.logs.String()) {
		if _, rest, ok := strings.Cut(line, " alert="); ok {
			name, _, _ := strings.Cut(rest, " ")
			list = append(list, name)
		}
	}
	f.logs.Reset()
	return list
}

func (f *fixture) check(t *testing.T, after time.Duration, want ...string) {
	t.Helper()
	f.server.Watch.Check(t.Context(), time.Now().Add(after))
	if got := f.alerts(); !reflect.DeepEqual(got, want) {
		t.Errorf("after %v: alerts %q, want %q", after, got, want)
	}
}

func TestHealthReports(t *testing.T) {
	f := newFixture(t)
	a := f.agent(t, nil)
	if code := a.report(t, 1, true, nil); code != 204 {
		t.Fatalf("a good report: %d", code)
	}
	f.alerts()
	for name, code := range map[string]int{
		"sent again": a.report(t, 1, true, nil),
		"older":      a.report(t, 0, true, nil),
	} {
		if code != 409 {
			t.Errorf("%s: %d", name, code)
		}
	}
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	for name, other := range map[string]*agent{
		"other key":    {f, otherKey, a.job},
		"unknown job":  {f, a.key, "5009-1"},
		"other file":   {f, a.key, "../bindings/5001-1"},
		"no job":       {f, a.key, ""},
		"not a number": {f, a.key, "5001-1.json"},
	} {
		if code := other.report(t, 2, true, nil); code != 403 {
			t.Errorf("%s: %d", name, code)
		}
	}
	body, _ := json.Marshal(api.HealthReport{Job: a.job, Number: 3, Working: true})
	bare := base64.StdEncoding.EncodeToString(ed25519.Sign(a.key, body))
	if code := f.post(t, api.HealthPath, body, api.SignatureHeader, bare, ""); code != 403 {
		t.Errorf("a signature made for something else: %d", code)
	}

	// Alerts from the job arrive once each. Names that nobody knows don't.
	f.alerts()
	a.report(t, 4, true, map[string]int{policy.AlertEBPF: 1, "a secret": 1})
	a.report(t, 5, true, map[string]int{policy.AlertEBPF: 1})
	a.report(t, 6, true, map[string]int{policy.AlertEBPF: 2})
	if logs := f.logs.String(); strings.Contains(logs, "a secret") {
		t.Error("logged text that isn't an alert name")
	}
	if got, want := f.alerts(), []string{policy.AlertEBPF, policy.AlertEBPF}; !reflect.DeepEqual(got, want) {
		t.Errorf("alerts %q, want %q", got, want)
	}
	a.report(t, 7, false, nil)
	a.report(t, 8, false, nil)
	if got, want := f.alerts(), []string{AlertBlind}; !reflect.DeepEqual(got, want) {
		t.Errorf("alerts %q, want %q", got, want)
	}

	// Without GitHub, the reports themselves say that the job goes on.
	f.server.Watch.GitHub = nil
	f.check(t, time.Second)
	a.report(t, 9, false, nil)
	f.check(t, time.Second)
	f.check(t, api.HealthLimit+time.Second)
	f.check(t, 10*time.Minute)
	if n := len(f.server.Watch.jobs); n != 0 {
		t.Errorf("%d jobs are still watched", n)
	}
}

func TestSilentAgent(t *testing.T) {
	f := newFixture(t)
	a := f.agent(t, nil)
	f.check(t, api.HealthLimit-time.Second)
	// Late once may mean that the VM is being switched off.
	f.check(t, api.HealthLimit+time.Second)
	f.check(t, api.HealthLimit+11*time.Second, AlertSilent)
	f.check(t, api.HealthLimit+21*time.Second)
	if len(f.gh.cancelled) > 0 {
		t.Errorf("cancelled a run in monitor mode: %q", f.gh.cancelled)
	}
	if code := a.report(t, 1, true, nil); code != 204 || !strings.Contains(f.logs.String(), "reports again") {
		t.Errorf("got %d and %s", code, f.logs)
	}

	// An agent also stops when its job ends.
	f = newFixture(t)
	f.agent(t, nil)
	f.gh.job["status"] = "completed"
	f.check(t, api.HealthLimit+time.Second)
	if n := len(f.server.Watch.jobs); n != 0 {
		t.Errorf("%d jobs are still watched", n)
	}

	// Nothing is decided while GitHub doesn't answer, and a restart of the
	// server changes nothing.
	f = newFixture(t)
	f.agent(t, nil)
	f.gh.down = true
	f.check(t, time.Minute)
	f.gh.down = false
	f.open(t)
	f.check(t, 2*time.Minute)
	f.check(t, 3*time.Minute, AlertSilent)
}

func TestCancelRuns(t *testing.T) {
	pull := strings.Replace(mainRef, "refs/heads/main", "refs/pull/7/merge", 1)
	for name, test := range map[string]struct {
		change map[string]any
		want   []string
	}{
		"monitor": {nil, nil},
		"enforce": {map[string]any{"workflow_ref": pull, "job_workflow_ref": pull, "event_name": "pull_request"}, []string{"cancel", "force-cancel"}},
	} {
		f := newFixture(t)
		f.server.Watch.Cancel = true
		f.agent(t, test.change)
		f.check(t, time.Minute)
		f.check(t, 2*time.Minute, AlertSilent)
		f.check(t, 3*time.Minute)
		f.gh.job["status"] = "completed"
		f.check(t, 10*time.Minute)
		f.check(t, 20*time.Minute)
		if !reflect.DeepEqual(f.gh.cancelled, test.want) {
			t.Errorf("%s mode: cancelled with %q, want %q", name, f.gh.cancelled, test.want)
		}
	}
	// Only cancelling needs a token that can write.
	f := newFixture(t)
	if err := f.server.GitHub.CancelRun(t.Context(), jobRef{"example-org/api", "456789", "5001", "9001", "1"}, false); err != nil {
		t.Fatal(err)
	}
	if want := []string{`{"permissions":{"actions":"write"},"repositories":["api"]}`}; !reflect.DeepEqual(f.gh.grants[len(f.gh.grants)-1:], want) {
		t.Errorf("asked for tokens with %q", f.gh.grants)
	}
}

func run1(event, branch, head string) map[string]any {
	return map[string]any{
		"event": event, "path": ".github/workflows/build.yml", "head_branch": branch,
		"repository": map[string]any{"full_name": "example-org/api"}, "head_repository": map[string]any{"full_name": head},
	}
}

func TestMissingAgent(t *testing.T) {
	f := newFixture(t)
	f.gh.run = run1("push", "main", "example-org/api")
	f.alerts()
	if code := f.event(t, "in_progress", nil); code != 204 {
		t.Fatalf("got %d", code)
	}
	f.check(t, checkInLimit-time.Second)
	f.server.Watch.Check(t.Context(), time.Now().Add(checkInLimit+time.Second))
	if logs := f.logs.String(); !strings.Contains(logs, "central policy: build.yml") || !strings.Contains(logs, "mode=monitor") {
		t.Errorf("logged %s", logs)
	}
	if got := f.alerts(); !reflect.DeepEqual(got, []string{AlertMissing}) {
		t.Errorf("alerts %q", got)
	}
	f.event(t, "completed", nil)
	f.check(t, time.Hour)

	// A job that ends early is noticed too, and one that asked for its policy
	// is fine.
	f.event(t, "in_progress", nil)
	f.event(t, "completed", nil)
	f.check(t, 0, AlertMissing)
	f.check(t, time.Minute)
	f.event(t, "in_progress", nil)
	f.agent(t, nil)
	f.event(t, "completed", nil)
	f.event(t, "completed", nil)
	f.check(t, time.Hour)
	if n := len(f.server.Watch.jobs); n != 0 {
		t.Errorf("%d jobs are still watched", n)
	}

	// The mode comes from the policy that the job should have asked for.
	f = newFixture(t)
	f.server.Watch.Cancel = true
	f.gh.run = run1("pull_request", "change", "example-org/api")
	f.event(t, "in_progress", nil)
	f.check(t, checkInLimit+time.Second, AlertMissing)
	if want := []string{"cancel"}; !reflect.DeepEqual(f.gh.cancelled, want) {
		t.Errorf("cancelled with %q", f.gh.cancelled)
	}
	// It may be slow rather than missing.
	f.gh.job["run_id"] = 9001
	f.agent(t, nil)
	f.check(t, 0)

	// Forks get no identity token, so their jobs can't ask.
	f = newFixture(t)
	f.gh.run = run1("pull_request", "main", "someone/api")
	f.event(t, "completed", nil)
	f.check(t, 0)

	// These jobs are of no interest.
	for name, change := range map[string]func(map[string]any){
		"other repository": func(e map[string]any) { e["repository"].(map[string]any)["id"] = 1 },
		"other owner":      func(e map[string]any) { e["repository"].(map[string]any)["owner"] = map[string]any{"id": 78} },
		"skipped":          func(e map[string]any) { e["workflow_job"].(map[string]any)["conclusion"] = "skipped" },
		"never started":    func(e map[string]any) { e["workflow_job"].(map[string]any)["runner_name"] = nil },
	} {
		if code := f.event(t, "completed", change); code != 204 || len(f.server.Watch.jobs) != 0 {
			t.Errorf("%s: got %d and %d jobs", name, code, len(f.server.Watch.jobs))
		}
	}
}

func TestEventRefusals(t *testing.T) {
	f := newFixture(t)
	body := []byte(`{"action":"completed"}`)
	for name, test := range map[string]struct {
		signature, kind string
		want            int
	}{
		"no signature":    {"", "workflow_job", 403},
		"other secret":    {signEvent("x", body), "workflow_job", 403},
		"not hex":         {"sha256=zz", "workflow_job", 403},
		"another event":   {signEvent(eventSecret, body), "ping", 204},
		"no job":          {signEvent(eventSecret, body), "workflow_job", 500},
		"other algorithm": {strings.Replace(signEvent(eventSecret, body), "sha256", "sha1", 1), "workflow_job", 403},
	} {
		if code := f.post(t, WebhookPath, body, "X-Hub-Signature-256", test.signature, test.kind); code != test.want {
			t.Errorf("%s: got %d, want %d", name, code, test.want)
		}
	}
	if code := f.event(t, "completed", func(e map[string]any) { e["repository"].(map[string]any)["full_name"] = "../x" }); code != 500 {
		t.Errorf("a path as the repository: got %d", code)
	}
	f.server.EventSecret = nil
	f.http.Config.Handler = f.server.Handler()
	if code := f.event(t, "completed", nil); code != 404 {
		t.Errorf("without a secret: got %d", code)
	}
}
