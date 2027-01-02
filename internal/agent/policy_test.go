package agent

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
	"github.com/georgejenkins/ci-guard/internal/gateway"
	"github.com/georgejenkins/ci-guard/internal/github"
	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/resolver"
	"github.com/georgejenkins/ci-guard/internal/runnerlog"
)

const storageHost = "productionresultssa0.blob.core.windows.net"

// fakeGitHub answers for one repository, whose policy file is in file. An empty
// file is missing.
type fakeGitHub struct {
	file     string
	firewall string
	meta     string
	broken   int // the status for the repository, or 0
}

func (f *fakeGitHub) start(t *testing.T) *github.Client {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /meta", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, f.meta) })
	mux.HandleFunc("GET /repos/example-org/api/", func(w http.ResponseWriter, r *http.Request) {
		const commit = "0123456789abcdef0123456789abcdef01234567"
		switch {
		case r.Header.Get("Authorization") != "Bearer job-token":
			w.WriteHeader(http.StatusNotFound)
		case f.broken != 0:
			if f.broken == http.StatusTooManyRequests {
				w.Header().Set("X-RateLimit-Remaining", "0")
			}
			w.WriteHeader(f.broken)
		case r.URL.String() == "/repos/example-org/api/commits/HEAD":
			io.WriteString(w, commit)
		case r.URL.String() == "/repos/example-org/api/contents/.github/ci-policy.yml?ref="+commit && f.file != "":
			io.WriteString(w, f.file)
		case r.URL.String() == "/repos/example-org/api/contents/.github/egress-firewall.yaml?ref="+strings.Repeat("a", 40) && f.firewall != "":
			io.WriteString(w, f.firewall)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	if f.meta == "" {
		f.meta = `{"domains": {"actions_inbound": {"full_domains": ["` + storageHost + `"]}}}`
	}
	return &github.Client{API: srv.URL, HTTP: srv.Client()}
}

func TestServerPolicy(t *testing.T) {
	var handler http.HandlerFunc
	requests := 0
	authorization := "Bearer the-token"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != "POST" || r.URL.Path != api.BindPath || r.Header.Get("Authorization") != authorization || r.Header.Get(api.JobHeader) != "build" {
			t.Errorf("got %s %s with %q", r.Method, r.URL, r.Header)
		}
		handler(w, r)
	}))
	defer srv.Close()
	client := srv.Client()
	client.CheckRedirect = bindClient().CheckRedirect
	id := &Setup{Server: srv.URL, Token: "the-token", Repository: "example-org/api", GitHubToken: "job-token", Job: "build"}
	gh := new(fakeGitHub).start(t)
	give := policy.StrictDefault()
	give.Mode = policy.ModeMonitor
	give.DNS = []string{"registry.npmjs.org"}
	want := give
	want.RunnerHosts = []string{storageHost}
	answer := func(name, key string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var req api.BindRequest
			json.NewDecoder(r.Body).Decode(&req)
			if key == "" {
				key = req.Key
			}
			json.NewEncoder(w).Encode(api.BindResponse{Key: key, Name: name, Version: "c1", Policy: give})
		}
	}
	fail := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			io.WriteString(w, body)
		}
	}
	get := func(s *Setup, limit time.Duration) (*jobPolicy, *binder, error) {
		requests = 0
		b := &binder{setup: s, client: client, github: gh, limit: limit}
		j, err := b.policy(t.Context())
		return j, b, err
	}
	with := func(change func(*Setup)) *Setup {
		s := *id
		change(&s)
		return &s
	}

	handler = answer("build.yml", "")
	j, b, err := get(id, time.Minute)
	if err != nil || j.problem != "" || j.report.Name != "build.yml" || j.report.Version != "c1" || j.report.Mode != policy.ModeMonitor || !reflect.DeepEqual(*j.policy, want) || len(b.key) == 0 {
		t.Errorf("got %+v, %v", j, err)
	}

	// A ticket says nothing about the job, so its numbers go with it.
	var asked api.BindRequest
	handler = func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		json.Unmarshal(data, &asked)
		r.Body = io.NopCloser(strings.NewReader(string(data)))
		answer("build.yml", "")(w, r)
	}
	authorization = "Ticket the-ticket"
	ticketed := with(func(s *Setup) { s.Ticket, s.Token, s.CheckRunID, s.RunAttempt = "the-ticket", "", "5002", "1" })
	if j, _, err := get(ticketed, time.Minute); err != nil || j.report.Name != "build.yml" || asked.CheckRunID != "5002" || asked.RunAttempt != "1" {
		t.Errorf("with a ticket: got %+v, %v after %+v", j, err, asked)
	}
	// If something else used it first, the job can't go on, even in monitor mode.
	handler = fail(409, `{"error": "something else has used a ticket for this job"}`)
	if j, _, err := get(ticketed, time.Minute); j != nil || err == nil || !strings.Contains(err.Error(), "something else") || requests != 1 {
		t.Errorf("with a used ticket: got %+v, %v after %d requests", j, err, requests)
	}
	authorization = "Bearer the-token"

	// The server may need a moment, such as while GitHub starts the job.
	handler = func(w http.ResponseWriter, r *http.Request) {
		if requests == 1 {
			fail(503, `{"error": "not yet", "retry": true}`)(w, r)
			return
		}
		answer("", "")(w, r)
	}
	if j, _, err := get(id, time.Minute); err != nil || requests != 2 {
		t.Errorf("got %+v, %v after %d requests", j, err, requests)
	}

	// Something else asked first. The policy still holds.
	handler = answer("build.yml", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if j, _, err := get(id, time.Minute); err != nil || !strings.Contains(j.problem, "before the agent did") {
		t.Errorf("got %+v, %v", j, err)
	}

	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the token was sent to another server")
	}))
	defer elsewhere.Close()
	for _, tt := range []struct {
		name    string
		id      *Setup
		handler http.HandlerFunc
		limit   time.Duration
		want    string
		times   int
	}{
		{"refused", id, fail(403, `{"error": "the job isn't running"}`), time.Minute, "the policy server refused: the job isn't running", 1},
		{"down", id, fail(502, "bad gateway"), 1200 * time.Millisecond, "returned 502", 2},
		{"not a policy", id, fail(200, `{}`), time.Minute, "isn't a policy", 1},
		{"redirect", id, http.RedirectHandler(elsewhere.URL, http.StatusTemporaryRedirect).ServeHTTP, time.Minute, "returned 307", 1},
		{"plain HTTP", with(func(s *Setup) { s.Server = "http://policy.example.com" }), nil, time.Minute, "must start with https://", 0},
		{"no server there", with(func(s *Setup) { s.Server = "https://127.0.0.1:1" }), nil, 500 * time.Millisecond, "can't be reached", 0},
		{"no token from GitHub", with(func(s *Setup) { s.Error = "GitHub returned status 500" }), nil, time.Minute, "GitHub returned status 500", 0},
		{"no repository", with(func(s *Setup) { s.Repository = "" }), nil, time.Minute, "which repository", 0},
		{"broken settings", with(func(s *Setup) { s.Settings = "version: 7" }), nil, time.Minute, "settings.yml in the action's release isn't valid", 0},
	} {
		handler = tt.handler
		j, _, err := get(tt.id, tt.limit)
		if j != nil || err == nil || !strings.Contains(err.Error(), tt.want) || requests != tt.times {
			t.Errorf("%s: got %+v, %v after %d requests", tt.name, j, err, requests)
		}
	}

	// A job that can't have a token gets the strict default, in the mode that
	// the release's settings say.
	for settings, mode := range map[string]policy.Mode{
		"": policy.ModeMonitor,
		"version: 1\nenforce_unlisted_from: 2020-01-01\nblocklist: [evil.example]": policy.ModeEnforce,
	} {
		j, _, err := get(with(func(s *Setup) { s.Token, s.Settings = "", settings }), time.Minute)
		if err != nil || j.policy.Mode != mode || j.report.Mode != mode || !strings.Contains(j.report.Reason, "no ticket from its workflow's guard job") || requests != 0 ||
			j.policy.Blocks("evil.example") != (settings != "") || !j.policy.AllowsRequest("api.github.com", "POST", "/repos/example-org/api/issues") ||
			!j.policy.AllowsHost(storageHost) || j.policy.AllowsHost("evilaccount.blob.core.windows.net") {
			t.Errorf("without a token: got %+v, %v", j, err)
		}
	}
}

func TestAdjust(t *testing.T) {
	for _, tt := range []struct {
		mode   policy.Mode
		docker policy.DockerAccess
		sudo   bool
		want   string // the advisory
	}{
		{policy.ModeEnforce, policy.DockerBuild, false, ""},
		{policy.ModeEnforce, policy.DockerRestricted, false, ""},
		{policy.ModeEnforce, policy.DockerNone, true, "This policy allows sudo, so any step can switch the rules off."},
		{policy.ModeEnforce, policy.DockerFull, false, "This policy allows docker: full, so any step can switch the rules off."},
		{policy.ModeEnforce, policy.DockerFull, true, "This policy allows sudo and docker: full, so any step can switch the rules off."},
		{policy.ModeMonitor, policy.DockerFull, true, ""},
	} {
		e := policy.StrictDefault()
		e.Mode, e.Docker, e.Sudo = tt.mode, tt.docker, tt.sudo
		j := &jobPolicy{policy: &e}
		new(binder).adjust(j)
		if e.Mode != tt.mode || j.report.Advisory != tt.want {
			t.Errorf("%+v: got %+v", tt, j.report)
		}
	}
}

func TestStorageFailure(t *testing.T) {
	gh := (&fakeGitHub{meta: "{}"}).start(t)
	for _, mode := range []policy.Mode{policy.ModeEnforce, policy.ModeMonitor} {
		b := &binder{setup: new(Setup), github: gh}
		e := policy.StrictDefault()
		e.Mode = mode
		j := &jobPolicy{policy: &e}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		err := b.addStorage(ctx, j)
		cancel()
		if (err != nil) != (mode == policy.ModeEnforce) || (j.problem != "") != (mode == policy.ModeMonitor) {
			t.Errorf("%s: got %+v, %v", mode, j, err)
		}
	}
}

func TestStandalone(t *testing.T) {
	const maximum = `
version: 1
mode: monitor
dns: [registry.npmjs.org, pypi.org]
privileges: { docker: build }
`
	for _, tt := range []struct {
		name, file, maximum string
		broken              int
		err, reason         string
		check               func(j *jobPolicy) bool
	}{
		{name: "narrowed", file: "version: 1\nmode: enforce\ndns: [pypi.org, evil.example]", maximum: maximum, check: func(j *jobPolicy) bool {
			e := j.policy
			return e.Mode == policy.ModeEnforce && e.AllowsHost("pypi.org") && !e.AllowsHost("registry.npmjs.org") && !e.AllowsHost("evil.example") &&
				e.Blocks("blocked.example") && len(e.Credentials) == 1 && len(e.RiskySettings.Programs) == 1 && e.AllowsHost(storageHost) && len(j.report.NotApplied) == 1 && strings.Contains(j.report.NotApplied[0], "evil.example") &&
				j.report.Name == policy.LocalFile && j.report.Mode == policy.ModeEnforce && strings.HasPrefix(j.report.Version, "0123")
		}},
		{name: "missing file", maximum: maximum, reason: "has no .github/ci-policy.yml", check: func(j *jobPolicy) bool {
			return j.policy.Mode == policy.ModeMonitor && !j.policy.AllowsHost("pypi.org") && j.policy.AllowsRequest("github.com", "POST", "/example-org/api.git/git-receive-pack")
		}},
		{name: "rules for the job", file: "version: 1\njobs: {ci.yml/test: {dns: [pypi.org, evil.example], privileges: {sudo: true}}}", maximum: maximum, check: func(j *jobPolicy) bool {
			e := j.policy
			return e.AllowsHost("pypi.org") && !e.AllowsHost("registry.npmjs.org") && !e.AllowsHost("evil.example") && !e.Sudo && j.report.Entry == "ci.yml/test" && len(j.report.NotApplied) == 2
		}},
		{name: "invalid file", file: "version: 1\nmood: enforce", maximum: maximum, err: ".github/ci-policy.yml at commit 0123456789ab isn't valid"},
		{name: "no access", file: "version: 1", maximum: maximum, broken: 403, err: "contents: read"},
		{name: "missing maximum", file: "version: 1", err: "maximum-policy.yml in the action's release isn't valid"},
	} {
		gh := (&fakeGitHub{file: tt.file, broken: tt.broken}).start(t)
		b := &binder{github: gh, limit: time.Minute, setup: &Setup{
			Standalone: true, Maximum: tt.maximum, Settings: "version: 1\nblocklist: [blocked.example]\ncredentials: [{file: ~/.config/acme/token}]\nrisky_settings: {programs: [kubectl]}", Repository: "example-org/api", GitHubToken: "job-token",
			WorkflowRef: "example-org/api/.github/workflows/ci.yml@refs/heads/main", Job: "test",
		}}
		j, err := b.policy(t.Context())
		switch {
		case tt.err != "":
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("%s: got %v", tt.name, err)
			}
		case err != nil || !tt.check(j) || !strings.Contains(j.report.Reason, tt.reason):
			t.Errorf("%s: got %+v %+v, %v", tt.name, j, j.policy, err)
		}
	}
}

// Without a policy server and a maximum policy, a repository's own policy is all
// there is.
func TestOwnPolicy(t *testing.T) {
	const file = `
version: 1
mode: enforce
https: [{host: registry.npmjs.org, methods: [GET]}]
privileges: {sudo: false, docker: none}
expected_alerts: [{alert: raw-socket, program: ping, reason: it checks hosts}]
jobs:
  ci.yml/test:
    privileges: {sudo: true, docker: restricted}
  release.yml/publish:
    https: [{host: uploads.github.com, methods: [POST]}]
  e2e.yml/*: {mode: monitor}
`
	for _, tt := range []struct {
		name, file, workflow, job string
		broken                    int
		err, entry                string
		check                     func(e *policy.Effective) bool
	}{
		{name: "no file", check: func(e *policy.Effective) bool { return e == nil }},
		{name: "job without an entry", file: file, workflow: "ci.yml", job: "lint", check: func(e *policy.Effective) bool {
			return e.Mode == policy.ModeEnforce && !e.Sudo && e.Docker == policy.DockerNone && e.AllowsHost("registry.npmjs.org") && !e.AllowsHost("uploads.github.com") &&
				e.AllowsHost(storageHost) && len(e.ExpectedAlerts) == 1 && e.AllowsRequest("api.github.com", "POST", "/repos/example-org/api/issues") && !e.AllowsRequest("api.github.com", "POST", "/user/repos")
		}},
		{name: "more privileges", file: file, workflow: "ci.yml", job: "test", entry: "ci.yml/test", check: func(e *policy.Effective) bool {
			return e.Sudo && e.Docker == policy.DockerRestricted && e.AllowsHost("registry.npmjs.org")
		}},
		{name: "other hosts", file: file, workflow: "release.yml", job: "publish", entry: "release.yml/publish", check: func(e *policy.Effective) bool {
			return !e.Sudo && e.AllowsHost("uploads.github.com") && !e.AllowsHost("registry.npmjs.org")
		}},
		{name: "monitored", file: file, workflow: "e2e.yml", job: "x", entry: "e2e.yml/*", check: func(e *policy.Effective) bool { return e.Mode == policy.ModeMonitor }},
		{name: "nothing said", file: "version: 1", workflow: "ci.yml", job: "test", check: func(e *policy.Effective) bool {
			return e.Mode == policy.ModeEnforce && !e.AllowsHost("registry.npmjs.org")
		}},
		{name: "unknown job", file: file, workflow: "ci.yml", err: "didn't say which job"},
		{name: "invalid file", file: file + "  ci.yml: {}", workflow: "other.yml", job: "x", err: "isn't a job"},
		// Going on without a policy would let a job switch off that of others.
		{name: "no access", broken: 404, err: "contents: read"},
		{name: "limit used up", broken: 429, err: "can't be read: GitHub returned 429 for /repos/example-org/api/commits/HEAD, because its limit for requests is used up"},
		{name: "GitHub is down", broken: 503, err: "can't be read: GitHub returned 503"},
	} {
		gh := (&fakeGitHub{file: tt.file, broken: tt.broken}).start(t)
		b := &binder{github: gh, limit: time.Second / 2, setup: &Setup{
			Repository: "example-org/api", GitHubToken: "job-token", WorkflowRef: "example-org/api/.github/workflows/" + tt.workflow + "@refs/heads/main", Job: tt.job,
		}}
		j, err := b.policy(t.Context())
		switch {
		case tt.err != "":
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("%s: got %v", tt.name, err)
			}
		case err != nil || !tt.check(j.policy) || j.report.Entry != tt.entry || len(j.report.NotApplied) > 0:
			t.Errorf("%s: got %+v %+v, %v", tt.name, j, j.policy, err)
		}
	}
	// A workflow that an organization requires isn't the repository's own.
	b := &binder{github: (&fakeGitHub{file: file}).start(t), limit: time.Second, setup: &Setup{
		Repository: "example-org/api", GitHubToken: "job-token", WorkflowRef: "example-org/other/.github/workflows/ci.yml@refs/heads/main", Job: "test",
	}}
	if j, err := b.policy(t.Context()); err != nil || j.policy.Sudo || j.report.Entry != "" {
		t.Errorf("another repository's workflow: got %+v, %v", j, err)
	}
}

func TestTakeSetup(t *testing.T) {
	file := filepath.Join(t.TempDir(), "setup.json")
	if s, err := takeSetup(file); err == nil {
		t.Errorf("without a file, got %+v", s)
	}
	os.WriteFile(file, []byte(`{"server": "https://policy.example.com", "token": "x"}`), 0o600)
	s, err := takeSetup(file)
	if err != nil || s.Token != "x" {
		t.Errorf("got %+v, %v", s, err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("the token was left on disk")
	}
}

func TestEvents(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn)
	go func() {
		c, _ := l.Accept()
		accepted <- c
	}()
	m := monitor.New(runnerlog.New(), time.Now(), nil)
	e := &events{ready: make(chan struct{}), trusts: func(c, _ netip.AddrPort) bool { return c.Port() == 1 }}
	if err := e.sync(t.Context()); err != errNoGateway {
		t.Errorf("got %v", err)
	}
	broken := make(chan error, 1)
	go func() { broken <- e.read(t.Context(), socket) }()
	c := <-accepted
	// The other end is ready a little later.
	for connected := false; !connected; time.Sleep(time.Millisecond) {
		e.mu.Lock()
		connected = e.conn != nil
		e.mu.Unlock()
	}
	// The gateway hears from the agent before monitoring is ready.
	var id string
	if fmt.Fscanln(c, &id); id != gateway.Alive {
		t.Errorf("got %q first", id)
	}
	enc := json.NewEncoder(c)
	self, _ := os.Hostname()
	at := time.Now()
	client, server := netip.MustParseAddrPort("10.0.0.4:1"), netip.MustParseAddrPort("192.0.2.1:443")
	for _, ev := range []gateway.Event{
		{Lookup: &resolver.Query{Time: at, Protocol: "udp", Client: client, Server: server, Name: self}},
		{Lookup: &resolver.Query{Time: at, Protocol: "udp", Client: client, Server: server, Name: "a.example", Blocked: true}},
		{Request: &gateway.Request{Time: at, Opened: at, Client: client, Server: server, Host: "b.example", Method: "GET", Path: "/x/ghp_plantedSecret1234567890123456789012", Blocked: true}},
		{Lost: "Something is missing."},
	} {
		enc.Encode(ev)
	}
	e.handle = record(m)
	close(e.ready)
	synced := make(chan error, 1)
	go func() { synced <- e.sync(t.Context()) }()
	fmt.Fscanln(c, &id)
	enc.Encode(gateway.Event{Sync: id})
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
	for _, q := range []*gateway.Question{{ID: 1, Client: client, Server: server}, {ID: 2, Client: server, Server: client}} {
		enc.Encode(gateway.Event{Question: q})
		if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || line != q.Answer(q.ID == 1)+"\n" {
			t.Errorf("got %q, %v", line, err)
		}
	}
	r := m.Report(time.Now())
	data, _ := json.Marshal(r)
	if len(r.Lookups) != 1 || !r.Lookups[0].Blocked || len(r.Requests) != 1 || r.Requests[0].Host != "b.example" || !strings.Contains(string(data), "Something is missing.") {
		t.Errorf("got %s", data)
	}
	if strings.Contains(string(data), "plantedSecret") {
		t.Error("the report has a token")
	}
	// A broken connection also ends a wait.
	go func() { synced <- e.sync(t.Context()) }()
	fmt.Fscanln(c, &id)
	c.Close()
	if <-broken == nil || <-synced != errNoGateway {
		t.Error("the end of the connection was not noticed")
	}
}

func TestRootOnly(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("this test needs root")
	}
	// In a user namespace, the system's files seem to belong to nobody.
	if info, _ := os.Stat("/"); info.Sys().(*syscall.Stat_t).Uid == 0 {
		if err := rootOnly("/usr/lib"); err != nil {
			t.Error(err)
		}
	}
	if err := rootOnly(t.TempDir()); err == nil {
		t.Error("a folder in /tmp passed")
	}
}

func TestFirewallRules(t *testing.T) {
	const right = "mode: enforce\nallow: [pypi.org]\n"
	for _, tt := range []struct{ name, mode, rules, commit, err string }{
		{"matching", "enforce", right, strings.Repeat("a", 40), ""},
		{"too wide", "enforce", "mode: enforce\nallow: [pypi.org, evil.example]\n", strings.Repeat("a", 40), `aaaaaaaaaaaa doesn't match the policy: it allows "evil.example"`},
		{"not enforced", "enforce", "mode: log\n", strings.Repeat("a", 40), "not enforce"},
		{"missing", "enforce", "", strings.Repeat("a", 40), "contents: read"},
		{"no commit", "enforce", right, "../x", "which commit"},
		{"monitor mode", "monitor", "", "", ""},
	} {
		gh := (&fakeGitHub{file: "version: 1", firewall: tt.rules}).start(t)
		b := &binder{github: gh, limit: time.Minute, setup: &Setup{
			Standalone: true, Maximum: "version: 1\nmode: " + tt.mode + "\ndns: [pypi.org]", Repository: "example-org/api", GitHubToken: "job-token",
			Firewall: true, Commit: tt.commit,
		}}
		_, err := b.policy(t.Context())
		if (tt.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tt.err)) {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}
