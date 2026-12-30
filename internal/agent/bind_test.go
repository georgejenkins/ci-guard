package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/georgejenkins/musical-spork/internal/api"
	"github.com/georgejenkins/musical-spork/internal/policy"
)

func TestGetPolicy(t *testing.T) {
	var handler http.HandlerFunc
	requests := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != "POST" || r.URL.Path != api.BindPath || r.Header.Get("Authorization") != "Bearer the-token" {
			t.Errorf("got %s %s with %q", r.Method, r.URL, r.Header.Get("Authorization"))
		}
		handler(w, r)
	}))
	defer srv.Close()
	client := srv.Client()
	client.CheckRedirect = bindClient().CheckRedirect
	id := &Identity{Server: srv.URL, Token: "the-token"}
	give := policy.StrictDefault()
	give.Mode = policy.ModeMonitor
	give.DNS = []string{"registry.npmjs.org"}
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
	get := func(id *Identity, limit time.Duration) (*boundPolicy, ed25519.PrivateKey) {
		requests = 0
		return getPolicy(t.Context(), id, client, limit)
	}

	handler = answer("build.yml", "")
	b, key := get(id, time.Minute)
	if b.problem != "" || b.report.Name != "build.yml" || b.report.Version != "c1" || b.report.Mode != policy.ModeMonitor || !reflect.DeepEqual(*b.policy, give) || len(key) == 0 {
		t.Errorf("got %+v", b)
	}

	// The server may need a moment, such as while GitHub starts the job.
	handler = func(w http.ResponseWriter, r *http.Request) {
		if requests == 1 {
			fail(503, `{"error": "not yet", "retry": true}`)(w, r)
			return
		}
		answer("", "")(w, r)
	}
	if b, _ := get(id, time.Minute); b.problem != "" || requests != 2 || b.report.Reason != "No central policy matches this job." {
		t.Errorf("got %+v after %d requests", b, requests)
	}

	// Something else asked first. The policy still holds.
	handler = answer("build.yml", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if b, _ := get(id, time.Minute); b.policy == nil || !strings.Contains(b.problem, "before the agent did") {
		t.Errorf("got %+v", b)
	}

	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the token was sent to another server")
	}))
	defer elsewhere.Close()
	for _, tt := range []struct {
		name    string
		id      *Identity
		handler http.HandlerFunc
		limit   time.Duration
		want    string
		times   int
	}{
		{"refused", id, fail(403, `{"error": "the job isn't running"}`), time.Minute, "the policy server refused: the job isn't running", 1},
		{"down", id, fail(502, "bad gateway"), 1200 * time.Millisecond, "returned 502", 2},
		{"not a policy", id, fail(200, `{}`), time.Minute, "isn't a policy", 1},
		{"redirect", id, http.RedirectHandler(elsewhere.URL, http.StatusTemporaryRedirect).ServeHTTP, time.Minute, "returned 307", 1},
		{"plain HTTP", &Identity{Server: "http://policy.example.com", Token: "x"}, nil, time.Minute, "must start with https://", 0},
		{"no server there", &Identity{Server: "https://127.0.0.1:1", Token: "x"}, nil, 500 * time.Millisecond, "can't be reached", 0},
		{"no token from GitHub", &Identity{Server: srv.URL, Error: "GitHub returned status 500"}, nil, time.Minute, "GitHub returned status 500", 0},
	} {
		handler = tt.handler
		b, _ := get(tt.id, tt.limit)
		if b.policy != nil || !strings.Contains(b.problem, tt.want) || requests != tt.times {
			t.Errorf("%s: got %+v after %d requests", tt.name, b, requests)
		}
	}

	// A job that can't have a token gets the strict default.
	b, _ = get(&Identity{Server: srv.URL}, time.Minute)
	if b.problem != "" || b.policy == nil || !reflect.DeepEqual(*b.policy, policy.StrictDefault()) || !strings.Contains(b.report.Reason, "id-token: write") || requests != 0 {
		t.Errorf("without a token: got %+v", b)
	}
	// Without a server there is no policy, and that isn't a problem.
	if b, _ := get(nil, time.Minute); b.policy != nil || b.problem != "" {
		t.Errorf("without a server: got %+v", b)
	}
}

func TestTakeIdentity(t *testing.T) {
	file := filepath.Join(t.TempDir(), "identity.json")
	if id, err := takeIdentity(file); id != nil || err != nil {
		t.Errorf("got %+v, %v", id, err)
	}
	os.WriteFile(file, []byte(`{"server": "https://policy.example.com", "token": "x"}`), 0o600)
	id, err := takeIdentity(file)
	if err != nil || id.Token != "x" {
		t.Errorf("got %+v, %v", id, err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("the token was left on disk")
	}
}
