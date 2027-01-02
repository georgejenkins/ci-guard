package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

const (
	audience = "https://policy.example.com"
	ownerID  = "77"
	mainRef  = "example-org/api/.github/workflows/build.yml@refs/heads/main"
	mainSHA  = "0123456789abcdef0123456789abcdef01234567"
)

var b64 = base64.RawURLEncoding

// issuer stands in for GitHub's token service.
type issuer struct {
	*httptest.Server
	mu      sync.Mutex
	key     *rsa.PrivateKey
	kid     string
	down    bool
	fetches int
}

func newIssuer(t *testing.T) *issuer {
	is := &issuer{key: newKey(t), kid: "key-1"}
	is.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		is.mu.Lock()
		defer is.mu.Unlock()
		is.fetches++
		if is.down || r.URL.Path != "/.well-known/jwks" {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": is.kid,
			"n": b64.EncodeToString(is.key.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(is.key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(is.Close)
	return is
}

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (is *issuer) claims(change map[string]any) map[string]any {
	c := map[string]any{
		"iss": is.URL, "aud": audience, "sub": "repo:example-org/api:ref:refs/heads/main",
		"iat": time.Now().Unix(), "nbf": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		"check_run_id": "5001", "run_id": "9001", "run_attempt": "1", "repository": "example-org/api",
		"repository_id": "456789", "repository_owner_id": ownerID, "workflow_ref": mainRef, "workflow_sha": mainSHA, "job_workflow_ref": mainRef,
		"event_name": "push", "runner_environment": "github-hosted", "workflow": "build",
	}
	for k, v := range change {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func (is *issuer) token(change map[string]any) string {
	return sign(map[string]any{"alg": "RS256", "typ": "JWT", "kid": is.kid}, is.claims(change), is.key)
}

func sign(header, claims map[string]any, key *rsa.PrivateKey) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	text := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sum := sha256.Sum256([]byte(text))
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return text + "." + b64.EncodeToString(sig)
}

func newVerifier(t *testing.T, is *issuer) *Verifier {
	t.Helper()
	v, err := NewVerifier(is.URL, audience, []string{ownerID})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerify(t *testing.T) {
	is := newIssuer(t)
	v := newVerifier(t, is)
	id, err := v.Verify(t.Context(), is.token(map[string]any{"run_attempt": 2}))
	if err != nil {
		t.Fatal(err)
	}
	want := &Identity{"5001", "9001", "2", "example-org/api", "456789", ownerID, mainRef, mainSHA, mainRef, "push", "github-hosted", ""}
	if !reflect.DeepEqual(id, want) {
		t.Errorf("got %+v", id)
	}

	otherKey := newKey(t)
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": "key-1"}
	good := is.token(nil)
	parts := strings.Split(good, ".")
	changed, _ := json.Marshal(is.claims(map[string]any{"repository_id": "1"}))
	noneHeader := b64.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	hsHeader := b64.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT","kid":"key-1"}`))
	mac := hmac.New(sha256.New, x509.MarshalPKCS1PublicKey(&is.key.PublicKey))
	mac.Write([]byte(hsHeader + "." + parts[1]))
	for name, token := range map[string]string{
		"empty":                "",
		"not a token":          "a.b.c",
		"signed by other key":  sign(header, is.claims(nil), otherKey),
		"changed claims":       parts[0] + "." + b64.EncodeToString(changed) + "." + parts[2],
		"no signature":         parts[0] + "." + parts[1] + ".",
		"alg none":             noneHeader + "." + parts[1] + ".",
		"alg HS256":            hsHeader + "." + parts[1] + "." + b64.EncodeToString(mac.Sum(nil)),
		"wrong issuer":         is.token(map[string]any{"iss": "https://token.actions.example.com"}),
		"issuer with a path":   is.token(map[string]any{"iss": is.URL + "/example-org"}),
		"wrong audience":       is.token(map[string]any{"aud": "https://other.example.com"}),
		"default audience":     is.token(map[string]any{"aud": "https://github.com/example-org"}),
		"no audience":          is.token(map[string]any{"aud": nil}),
		"expired":              is.token(map[string]any{"exp": time.Now().Add(-time.Second).Unix()}),
		"no expiry":            is.token(map[string]any{"exp": nil}),
		"not valid yet":        is.token(map[string]any{"nbf": time.Now().Add(time.Hour).Unix()}),
		"no check_run_id":      is.token(map[string]any{"check_run_id": nil}),
		"path in check_run_id": is.token(map[string]any{"check_run_id": "../../5001"}),
		"negative attempt":     is.token(map[string]any{"run_attempt": -1}),
		"path in repository":   is.token(map[string]any{"repository": "example-org/.."}),
		"other owner":          is.token(map[string]any{"repository_owner_id": "78"}),
		"no owner":             is.token(map[string]any{"repository_owner_id": nil}),
	} {
		if id, err := v.Verify(t.Context(), token); err == nil {
			t.Errorf("%s: accepted as %+v", name, id)
		}
	}
}

func TestSigningKeys(t *testing.T) {
	is := newIssuer(t)
	is.down = true
	v := newVerifier(t, is)
	if _, err := v.Verify(t.Context(), is.token(nil)); !isErr(err, errKeys) {
		t.Fatalf("while the keys can't be read: %v", err)
	}
	// Many tokens with unknown keys must not cause many requests.
	for range 20 {
		if _, err := v.Verify(t.Context(), is.token(nil)); !isErr(err, errKeys) {
			t.Fatal(err)
		}
	}
	if is.fetches != 1 {
		t.Errorf("fetched the keys %d times", is.fetches)
	}

	is.down = false
	v = newVerifier(t, is)
	if _, err := v.Verify(t.Context(), is.token(nil)); err != nil {
		t.Fatal(err)
	}
	// A forged token is refused without asking GitHub again, even just after a
	// fetch.
	before := is.fetches
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": is.kid}
	if _, err := v.Verify(t.Context(), sign(header, is.claims(nil), newKey(t))); err == nil || isErr(err, errKeys) {
		t.Errorf("forged token: %v", err)
	}
	// Known keys keep working when GitHub is down, however old they are.
	is.down = true
	if _, err := v.Verify(t.Context(), is.token(nil)); err != nil {
		t.Error(err)
	}
	if is.fetches != before {
		t.Errorf("%d more requests", is.fetches-before)
	}
	keys := v.keys
	keys.fetched, keys.tried = keys.fetched.Add(-2*maxKeyAge), keys.tried.Add(-2*maxKeyAge)
	if _, err := v.Verify(t.Context(), is.token(nil)); err != nil || is.fetches != before+1 {
		t.Errorf("old keys: %v after %d requests", err, is.fetches-before)
	}
	// GitHub can replace its key at any time. The old one then stops working.
	old := is.token(nil)
	is.down, is.key, is.kid = false, newKey(t), "key-2"
	keys.tried = time.Time{}
	if _, err := v.Verify(t.Context(), is.token(nil)); err != nil {
		t.Errorf("new key: %v", err)
	}
	keys.tried = time.Time{}
	if _, err := v.Verify(t.Context(), old); err == nil || isErr(err, errKeys) {
		t.Errorf("replaced key: %v", err)
	}
}

func isErr(err, target error) bool {
	return err != nil && strings.Contains(err.Error(), target.Error())
}

// fakeGitHub stands in for GitHub's API.
type fakeGitHub struct {
	*httptest.Server
	mu        sync.Mutex
	installed bool
	job       map[string]any // nil means not found
	run       map[string]any
	down      bool
	commit    string
	files     map[string]string
	local     map[string]string // the repository's own policy, by branch
	workflow  string            // the file at mainSHA, or empty if it is missing
	requests  []string
	grants    []string
	cancelled []string
}

func newFakeGitHub(t *testing.T) (*fakeGitHub, *GitHub) {
	key := newKey(t)
	f := &fakeGitHub{installed: true, commit: "c1", files: map[string]string{}}
	f.job = map[string]any{"id": 5001, "run_id": 9001, "run_attempt": 1, "status": "in_progress"}
	mux := http.NewServeMux()
	checkApp := func(r *http.Request) bool {
		parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
		if len(parts) != 3 {
			return false
		}
		sig, _ := b64.DecodeString(parts[2])
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		var c struct {
			Iss      string
			Iat, Exp int64
		}
		data, _ := b64.DecodeString(parts[1])
		json.Unmarshal(data, &c)
		return rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig) == nil && c.Iss == "app-1" && c.Exp-c.Iat <= 600
	}
	mux.HandleFunc("GET /repos/{owner}/{repo}/installation", func(w http.ResponseWriter, r *http.Request) {
		if !checkApp(r) {
			http.Error(w, "bad app token", http.StatusUnauthorized)
		} else if !f.installed {
			http.NotFound(w, r)
		} else {
			io.WriteString(w, `{"id": 42}`)
		}
	})
	mux.HandleFunc("POST /app/installations/42/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		if !checkApp(r) {
			http.Error(w, "bad app token", http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		f.grants = append(f.grants, string(body))
		var req struct {
			Repositories []string
			Permissions  map[string]string
		}
		json.Unmarshal(body, &req)
		w.WriteHeader(http.StatusCreated)
		for p := range req.Permissions {
			json.NewEncoder(w).Encode(map[string]any{"token": p + ":" + strings.Join(req.Repositories, ","), "expires_at": time.Now().Add(time.Hour)})
		}
	})
	mux.HandleFunc("GET /repos/example-org/api/actions/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer actions:api" {
			http.Error(w, "", http.StatusForbidden)
		} else if f.job == nil {
			http.NotFound(w, r)
		} else {
			json.NewEncoder(w).Encode(f.job)
		}
	})
	mux.HandleFunc("GET /repos/example-org/api/actions/runs/9001", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer actions:api" {
			http.Error(w, "", http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(f.run)
	})
	mux.HandleFunc("POST /repos/example-org/api/actions/runs/9001/{how}", func(w http.ResponseWriter, r *http.Request) {
		f.cancelled = append(f.cancelled, r.PathValue("how"))
		w.WriteHeader(http.StatusAccepted)
	})
	contents := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer contents:policies" {
				http.Error(w, "", http.StatusForbidden)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /repos/example-org/policies/commits/HEAD", contents(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, f.commit)
	}))
	mux.HandleFunc("GET /repos/example-org/policies/contents/ci", contents(func(w http.ResponseWriter, r *http.Request) {
		list := []map[string]any{{"name": "README.md", "type": "file"}, {"name": "old.yml", "type": "dir"}}
		for name, data := range f.files {
			list = append(list, map[string]any{"name": name, "type": "file", "size": len(data)})
		}
		json.NewEncoder(w).Encode(list)
	}))
	mux.HandleFunc("GET /repos/example-org/policies/contents/ci/{name}", contents(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ref") != f.commit {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, f.files[r.PathValue("name")])
	}))
	local := func(w http.ResponseWriter, r *http.Request) {
		file, ok := f.local[strings.TrimPrefix(r.URL.Query().Get("ref"), "commit-of-")]
		if r.Header.Get("Authorization") != "Bearer contents:api" {
			http.Error(w, "", http.StatusForbidden)
		} else if branch := r.PathValue("branch"); branch != "" {
			io.WriteString(w, "commit-of-"+branch)
		} else if ok {
			io.WriteString(w, file)
		} else {
			http.NotFound(w, r)
		}
	}
	mux.HandleFunc("GET /repos/example-org/api/contents/.github/workflows/build.yml", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer contents:api" {
			http.Error(w, "", http.StatusForbidden)
		} else if f.workflow == "" || r.URL.Query().Get("ref") != mainSHA {
			http.NotFound(w, r)
		} else {
			io.WriteString(w, f.workflow)
		}
	})
	mux.HandleFunc("GET /repos/example-org/api/commits/{branch...}", local)
	mux.HandleFunc("GET /repos/example-org/api/contents/.github/ci-policy.yml", local)
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		if f.down {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.Close)
	g, err := NewGitHub(f.URL, "app-1", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if err != nil {
		t.Fatal(err)
	}
	return f, g
}

const (
	monitorPolicy = "version: 1\nmatch: {repository_id: \"456789\", workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main}\nmode: monitor\ndns: [registry.npmjs.org]\n"
	pullPolicy    = "version: 1\nmatch: {repository_id: \"456789\", workflow_ref: example-org/api/.github/workflows/build.yml@refs/pull/*}\nmode: enforce\n"
	overlapping   = "version: 1\nmatch: {repository_id: \"456789\", event_name: [push]}\nmode: monitor\n"
)

type fixture struct {
	is     *issuer
	gh     *fakeGitHub
	server *Server
	http   *httptest.Server
	data   string
	logs   *bytes.Buffer
	rules  string // the header of an agent, if not empty
	jobID  string // the same
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{is: newIssuer(t), data: t.TempDir(), logs: new(bytes.Buffer)}
	var g *GitHub
	f.gh, g = newFakeGitHub(t)
	f.gh.files = map[string]string{"build.yml": monitorPolicy, "pull.yml": pullPolicy}
	f.server = &Server{Verifier: newVerifier(t, f.is), GitHub: g, EventSecret: []byte(eventSecret), Log: slog.New(slog.NewTextHandler(f.logs, nil))}
	f.open(t)
	f.http = httptest.NewServer(f.server.Handler())
	t.Cleanup(f.http.Close)
	return f
}

// open loads everything that the server keeps, as a restart does.
func (f *fixture) open(t *testing.T) {
	t.Helper()
	var err error
	if f.server.Store, err = OpenStore(filepath.Join(f.data, "bindings")); err != nil {
		t.Fatal(err)
	}
	if f.server.Tickets, err = OpenTickets(filepath.Join(f.data, "tickets")); err != nil {
		t.Fatal(err)
	}
	repo := &Repo{GitHub: f.server.GitHub, Repository: "example-org/policies", Folder: "ci"}
	if f.server.Policies, err = OpenPolicies(t.Context(), repo, filepath.Join(f.data, "policies.json"), f.server.Log); err != nil {
		t.Fatal(err)
	}
	if f.server.History, err = OpenHistory(f.data); err != nil {
		t.Fatal(err)
	}
	f.server.Watch = &Watch{Policies: f.server.Policies, Store: f.server.Store, History: f.server.History, Tickets: f.server.Tickets, GitHub: f.server.GitHub, Log: f.server.Log}
	if err := f.server.Watch.Load(time.Now()); err != nil {
		t.Fatal(err)
	}
}

func agentKey(t *testing.T) string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub)
}

func (f *fixture) bind(t *testing.T, token, key string) (int, *api.BindResponse, *api.ErrorResponse) {
	t.Helper()
	return f.ask(t, "Bearer "+token, api.BindRequest{Key: key})
}

func (f *fixture) ask(t *testing.T, authorization string, ask api.BindRequest) (int, *api.BindResponse, *api.ErrorResponse) {
	t.Helper()
	body, _ := json.Marshal(ask)
	req, _ := http.NewRequest("POST", f.http.URL+api.BindPath, bytes.NewReader(body))
	req.Header.Set("Authorization", authorization)
	if f.rules != "" {
		req.Header.Set(api.RulesHeader, f.rules)
	}
	if f.jobID != "" {
		req.Header.Set(api.JobHeader, f.jobID)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	ok, bad := new(api.BindResponse), new(api.ErrorResponse)
	json.Unmarshal(data, ok)
	json.Unmarshal(data, bad)
	return res.StatusCode, ok, bad
}

func TestBind(t *testing.T) {
	f := newFixture(t)
	key := agentKey(t)
	code, got, _ := f.bind(t, f.is.token(nil), key)
	if code != 200 || got.Name != "build.yml" || got.Version != "c1" || got.Key != key || got.Policy.Mode != policy.ModeMonitor {
		t.Fatalf("got %d %+v", code, got)
	}
	if want := []string{`{"permissions":{"contents":"read"},"repositories":["policies"]}`, `{"permissions":{"actions":"read"},"repositories":["api"]}`, `{"permissions":{"contents":"read"},"repositories":["api"]}`}; !reflect.DeepEqual(f.gh.grants, want) {
		t.Errorf("asked for tokens with %q", f.gh.grants)
	}

	// No match means the strict default.
	f.gh.job["id"] = 5002
	code, got, _ = f.bind(t, f.is.token(map[string]any{"check_run_id": "5002", "workflow_ref": strings.Replace(mainRef, "main", "other", 1)}), key)
	want := policy.StrictDefault().WithRepository("example-org/api")
	want.Mode = policy.ModeMonitor
	if code != 200 || got.Name != "" || !reflect.DeepEqual(got.Policy, want) || !strings.Contains(got.Reason, "monitor mode") {
		t.Errorf("no match: got %d %+v", code, got)
	}
	// The display name and sub play no part.
	f.gh.job["id"] = 5003
	code, got, _ = f.bind(t, f.is.token(map[string]any{"check_run_id": "5003", "repository_id": "1", "workflow": "build"}), key)
	if code != 200 || got.Name != "" {
		t.Errorf("same names in another repository: got %d %+v", code, got)
	}
}

func TestLocalPolicy(t *testing.T) {
	f := newFixture(t)
	job := 6000
	bind := func(change map[string]any) (int, *api.BindResponse, *api.ErrorResponse) {
		t.Helper()
		job++
		f.gh.job["id"] = job
		change = maps.Clone(change)
		change["check_run_id"] = job
		return f.bind(t, f.is.token(change), agentKey(t))
	}
	push := map[string]any{}
	pull := map[string]any{"event_name": "pull_request", "base_ref": "release/1", "head_ref": "evil", "workflow_ref": strings.Replace(mainRef, "heads/main", "pull/7/merge", 1)}
	f.gh.local = map[string]string{
		"HEAD":            "version: 1\nmode: enforce\ndns: [registry.npmjs.org, evil.example]\n",
		"heads/release/1": "version: 1\nkill_on: [raw-socket]\n",
		"heads/evil":      "version: 1\nmode: monitor\n",
	}
	code, got, _ := bind(push)
	if code != 200 || got.Policy.Mode != policy.ModeEnforce || got.Local != "commit-of-HEAD" || !got.Policy.AllowsHost("registry.npmjs.org") || got.Policy.AllowsHost("evil.example") {
		t.Errorf("got %d %+v", code, got)
	}
	if len(got.NotApplied) != 1 || !strings.Contains(got.NotApplied[0], "evil.example") {
		t.Errorf("not applied: %q", got.NotApplied)
	}
	// A pull request's own version of the file plays no part.
	code, got, _ = bind(pull)
	if code != 200 || got.Local != "commit-of-heads/release/1" || got.Policy.Mode != policy.ModeEnforce || len(got.Policy.KillOn) != 1 {
		t.Errorf("pull request: got %d %+v", code, got)
	}
	f.gh.local["HEAD"] = "version: 1\nmod: enforce\nmatch: {}\n"
	code, _, bad := bind(push)
	if code != 422 || bad.Retry || !strings.Contains(bad.Error, "2:1: error: unknown field") || !strings.Contains(bad.Error, "match is only allowed") {
		t.Errorf("invalid file: got %d %+v", code, bad)
	}
	delete(f.gh.local, "HEAD")
	if code, got, _ = bind(push); code != 200 || got.Local != "" || got.Policy.Mode != policy.ModeMonitor {
		t.Errorf("no file: got %d %+v", code, got)
	}
}

func TestRulesForJobs(t *testing.T) {
	f := newFixture(t)
	next := 6500
	bind := func(jobID string) (int, *api.BindResponse, *api.ErrorResponse) {
		t.Helper()
		next++
		f.gh.job["id"], f.jobID = next, jobID
		return f.bind(t, f.is.token(map[string]any{"check_run_id": next}), agentKey(t))
	}
	f.gh.local = map[string]string{"HEAD": "version: 1\njobs: {build.yml/test: {kill_on: [raw-socket]}, build.yml/*: {mode: enforce}, other.yml/x: {}}\n"}
	code, got, _ := bind("test")
	if code != 200 || got.Entry != "build.yml/test" || len(got.Policy.KillOn) != 1 || got.Policy.Mode != policy.ModeMonitor {
		t.Errorf("own rules for a job: got %d %+v", code, got)
	}
	if code, got, _ = bind("lint"); code != 200 || got.Entry != "build.yml/*" || len(got.Policy.KillOn) != 0 || got.Policy.Mode != policy.ModeEnforce {
		t.Errorf("own rules for other jobs: got %d %+v", code, got)
	}
	// An agent that doesn't say which job it is in could get the wrong rules.
	if code, _, bad := bind(""); code != 426 || !strings.Contains(bad.Error, "Use a newer one") {
		t.Errorf("old agent: got %d %+v", code, bad)
	}
	f.gh.local["HEAD"] = "version: 1\njobs: {build.yml/*: {mode: enforce}, other.yml/x: {}}\n"
	if code, got, _ = bind(""); code != 200 || got.Entry != "build.yml/*" {
		t.Errorf("old agent, the same rules for all jobs: got %d %+v", code, got)
	}
	if code, _, bad := bind("a/b"); code != 400 || !strings.Contains(bad.Error, "the job's ID") {
		t.Errorf("not an ID: got %d %+v", code, bad)
	}

	delete(f.gh.local, "HEAD")
	f.gh.files = map[string]string{
		"build.yml":   strings.Replace(monitorPolicy, "main}", "main, job: [build, test]}", 1),
		"publish.yml": strings.Replace(strings.Replace(monitorPolicy, "monitor", "enforce", 1), "main}", "main, job: [publish]}", 1),
	}
	f.gh.commit = "c2"
	if err := f.server.Policies.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"test": "build.yml", "publish": "publish.yml", "new": ""} {
		if code, got, _ = bind(id); code != 200 || got.Name != want {
			t.Errorf("central policy for %s: got %d %+v", id, code, got)
		}
	}
	if code, _, bad := bind(""); code != 426 {
		t.Errorf("central policies for jobs, old agent: got %d %+v", code, bad)
	}
	// Nobody knows the ID of a job that didn't ask for its policy.
	why, mode := (&run{Event: "push", Path: ".github/workflows/build.yml", HeadBranch: "main"}).expected(f.server.Policies.Current(), jobRef{Repository: "example-org/api", RepositoryID: "456789"}, time.Now())
	if mode != policy.ModeEnforce || !strings.HasSuffix(why, "central policy: build.yml or publish.yml") {
		t.Errorf("expected %s, %s", why, mode)
	}
}

func TestSettings(t *testing.T) {
	f := newFixture(t)
	other := map[string]any{"workflow_ref": strings.Replace(mainRef, "main", "other", 1)}
	for i, tt := range []struct {
		date string
		mode policy.Mode
	}{{"2020-01-01", policy.ModeEnforce}, {"2999-12-31", policy.ModeMonitor}} {
		f.gh.commit = "s" + tt.date
		f.gh.files["settings.yml"] = "version: 1\nblocklist: [evil.example]\nenforce_unlisted_from: " + tt.date + "\n" +
			"credentials: [{file: ~/.config/acme/token}]\nrisky_settings: {programs: [kubectl]}\nexpected_alerts: [{alert: raw-socket, program: ping, reason: it checks hosts}]\n"
		if err := f.server.Policies.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.gh.job["id"] = 7000 + i
		other["check_run_id"] = 7000 + i
		code, got, _ := f.bind(t, f.is.token(other), agentKey(t))
		if code != 200 || got.Policy.Mode != tt.mode || !reflect.DeepEqual(got.Policy.Blocklist, []string{"evil.example"}) {
			t.Errorf("from %s: got %d %+v", tt.date, code, got)
		}
		// These hold for jobs with a policy too.
		f.gh.job["id"] = 8000 + i
		_, listed, _ := f.bind(t, f.is.token(map[string]any{"check_run_id": 8000 + i}), agentKey(t))
		for _, e := range []policy.Effective{got.Policy, listed.Policy} {
			if len(e.Credentials) != 1 || len(e.RiskySettings.Programs) != 1 || e.Expected(policy.AlertRawSocket, "/usr/bin/ping", "") != "it checks hosts" {
				t.Errorf("from %s: got %+v", tt.date, e)
			}
		}
	}
}

// Nothing that a job sends later may change its policy.
func TestSecondRequest(t *testing.T) {
	f := newFixture(t)
	first := agentKey(t)
	pull := map[string]any{"workflow_ref": strings.Replace(mainRef, "heads/main", "pull/7/merge", 1)}
	code, want, _ := f.bind(t, f.is.token(pull), first)
	if code != 200 || want.Name != "pull.yml" || want.Policy.Mode != policy.ModeEnforce {
		t.Fatalf("got %d %+v", code, want)
	}
	same := func(when string) {
		t.Helper()
		for _, key := range []string{first, agentKey(t)} {
			code, got, _ := f.bind(t, f.is.token(pull), key)
			if code != 200 || !reflect.DeepEqual(got, want) {
				t.Errorf("%s: got %d %+v, want %+v", when, code, got, want)
			}
		}
	}
	same("again")
	if !strings.Contains(f.logs.String(), "a second key asked") {
		t.Error("the second key was not logged")
	}
	// A looser policy that is published later doesn't reach a running job.
	f.gh.commit, f.gh.files = "c2", map[string]string{"pull.yml": strings.Replace(pullPolicy, "enforce", "monitor", 1)}
	if err := f.server.Policies.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	same("after a policy change")
	f.open(t)
	same("after a restart")
	f.gh.job = nil
	f.is.down = true
	same("while GitHub is down")

	// Another attempt is another job.
	f.gh.job = map[string]any{"id": 5001, "run_id": 9001, "run_attempt": 2, "status": "in_progress"}
	again := maps.Clone(pull)
	again["run_attempt"] = "2"
	if code, got, _ := f.bind(t, f.is.token(again), first); code != 200 || got.Version != "c2" {
		t.Errorf("second attempt: got %d %+v", code, got)
	}
}

func TestFirstRequestWins(t *testing.T) {
	f := newFixture(t)
	token := f.is.token(nil)
	keys := make(chan string, 20)
	var wg sync.WaitGroup
	for range cap(keys) {
		key := agentKey(t)
		wg.Go(func() {
			_, got, _ := f.bind(t, token, key)
			keys <- got.Key
		})
	}
	wg.Wait()
	close(keys)
	first := <-keys
	for k := range keys {
		if k != first || k == "" {
			t.Fatalf("two agents were bound: %q and %q", first, k)
		}
	}
	entries, _ := os.ReadDir(filepath.Join(f.data, "bindings"))
	if len(entries) != 1 {
		t.Errorf("%d files are left", len(entries))
	}
}

// The first release of the agent would ignore rules that it doesn't know.
func TestOldAgents(t *testing.T) {
	f := newFixture(t)
	key := agentKey(t)
	bind := func(rules string, change func(*policy.Effective)) (int, string) {
		b := &Binding{Identity: Identity{CheckRunID: "5001", RunAttempt: "1"}, BindResponse: api.BindResponse{Key: key, Policy: policy.StrictDefault()}}
		change(&b.Policy)
		os.RemoveAll(f.server.Store.dir)
		if err := os.Mkdir(f.server.Store.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.server.Store.Create(b); err != nil {
			t.Fatal(err)
		}
		f.rules = rules
		code, _, bad := f.bind(t, f.is.token(nil), key)
		return code, bad.Error
	}
	for rules, want := range map[string]policy.TLSVisibility{"": policy.VisibilityOff, "2": policy.VisibilityOff, "3": policy.VisibilityAll} {
		bind(rules, func(p *policy.Effective) { p.Mode, p.TLSVisibility = policy.ModeMonitor, policy.VisibilityAll })
		if code, got, _ := f.bind(t, f.is.token(nil), key); code != 200 || got.Policy.TLSVisibility != want {
			t.Errorf("%q: got %d, %v", rules, code, got.Policy.TLSVisibility)
		}
	}
	limit := func(p *policy.Effective) { p.NoUserNamespaces = true }
	if code, got := bind("", limit); code != http.StatusUpgradeRequired || !strings.Contains(got, "Use a newer one") {
		t.Errorf("got %d %q", code, got)
	}
	for rules, change := range map[string]func(*policy.Effective){
		"2": limit, "": func(*policy.Effective) {}, "1": func(p *policy.Effective) { limit(p); p.Mode = policy.ModeMonitor },
	} {
		if code, got := bind(rules, change); code != 200 {
			t.Errorf("%q: got %d %q", rules, code, got)
		}
	}
}

func TestBindRefusals(t *testing.T) {
	f := newFixture(t)
	key := agentKey(t)
	for _, tt := range []struct {
		name  string
		token string
		key   string
		job   map[string]any
		app   bool
		code  int
		retry bool
	}{
		{"bad token", "a.b.c", key, nil, true, 401, false},
		{"other owner", f.is.token(map[string]any{"repository_owner_id": "78"}), key, nil, true, 403, false},
		{"bad key", f.is.token(nil), "abc", nil, true, 400, false},
		{"App not installed", f.is.token(nil), key, f.gh.job, false, 403, false},
		{"job not found yet", f.is.token(nil), key, nil, true, 503, true},
		{"job queued", f.is.token(nil), key, map[string]any{"id": 5001, "run_id": 9001, "run_attempt": 1, "status": "queued"}, true, 503, true},
		{"job finished", f.is.token(nil), key, map[string]any{"id": 5001, "run_id": 9001, "run_attempt": 1, "status": "completed"}, true, 403, false},
		{"other run", f.is.token(nil), key, map[string]any{"id": 5001, "run_id": 9002, "run_attempt": 1, "status": "in_progress"}, true, 403, false},
		{"other attempt", f.is.token(nil), key, map[string]any{"id": 5001, "run_id": 9001, "run_attempt": 2, "status": "in_progress"}, true, 403, false},
	} {
		f.gh.mu.Lock()
		f.gh.job, f.gh.installed = tt.job, tt.app
		f.gh.mu.Unlock()
		code, _, got := f.bind(t, tt.token, tt.key)
		if code != tt.code || got.Retry != tt.retry || got.Error == "" {
			t.Errorf("%s: got %d %+v", tt.name, code, got)
		}
		if b, _ := f.server.Store.Get("5001", "1"); b != nil {
			t.Fatalf("%s: a policy was bound", tt.name)
		}
	}
	if strings.Contains(f.logs.String(), strings.Split(f.is.token(nil), ".")[1]) {
		t.Error("a token was logged")
	}
}

func TestLastGoodPolicies(t *testing.T) {
	f := newFixture(t)
	p := f.server.Policies
	good := map[string]string{"build.yml": monitorPolicy, "pull.yml": pullPolicy}
	for i, change := range []map[string]string{
		{"extra.yml": overlapping},
		{"extra.yml": "version: 1\n"},
		{"extra.yml": "version: 1\nmatch: {repository_id: \"1\"}\nmod: enforce\n"},
	} {
		f.gh.commit = "bad" + string(rune('0'+i))
		f.gh.files = maps.Clone(good)
		maps.Copy(f.gh.files, change)
		if err := p.Refresh(t.Context()); err == nil {
			t.Errorf("%v was accepted", change)
		}
		if set := p.Current(); set.Version != "c1" || len(set.Policies) != 2 {
			t.Errorf("the last good set was replaced by %+v", set)
		}
		if err := p.Refresh(t.Context()); err != nil {
			t.Errorf("the same bad version was reported twice: %v", err)
		}
	}
	// A restart with bad files falls back to the last good ones.
	f.open(t)
	if set := f.server.Policies.Current(); set.Version != "c1" {
		t.Errorf("after a restart: %+v", set)
	}
	f.gh.commit, f.gh.files = "c3", map[string]string{"build.yml": monitorPolicy}
	if err := f.server.Policies.Refresh(t.Context()); err != nil || f.server.Policies.Current().Version != "c3" {
		t.Errorf("a fixed version was not loaded: %v", err)
	}
	// Going back to a version that was good before a bad one must work too.
	f.gh.commit = "bad9"
	f.gh.files = map[string]string{}
	if err := f.server.Policies.Refresh(t.Context()); err == nil {
		t.Error("an empty set was accepted")
	}
	f.gh.commit, f.gh.files = "c3", map[string]string{"build.yml": monitorPolicy}
	if err := f.server.Policies.Refresh(t.Context()); err != nil {
		t.Error(err)
	}
}

func TestDir(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.yml", monitorPolicy)
	write("README.md", "x")
	files, err := Dir(dir).Load(context.Background(), "")
	if err != nil || len(files.Data) != 1 {
		t.Fatalf("got %+v, %v", files, err)
	}
	if again, err := Dir(dir).Load(context.Background(), files.Version); again != nil || err != nil {
		t.Errorf("unchanged files were loaded again: %+v, %v", again, err)
	}
	write("a.yml", pullPolicy)
	if again, err := Dir(dir).Load(context.Background(), files.Version); again == nil || err != nil {
		t.Errorf("a change was missed: %v", err)
	}
}

func TestPrune(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"1", "2"} {
		if _, _, err := s.Create(&Binding{Identity: Identity{CheckRunID: id, RunAttempt: "1"}}); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-keep - time.Hour)
	os.Chtimes(filepath.Join(s.dir, "1-1.json"), old, old)
	if err := s.Prune(time.Now()); err != nil {
		t.Fatal(err)
	}
	a, _ := s.Get("1", "1")
	b, _ := s.Get("2", "1")
	if a != nil || b == nil {
		t.Errorf("got %v and %v", a, b)
	}
	if _, err := s.Get("../x", "1"); err == nil {
		t.Error("a path was accepted as an ID")
	}
}
