package docker

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestFilter(t *testing.T) {
	dir := t.TempDir()
	var reached []string
	l, err := net.Listen("unix", filepath.Join(dir, "docker.sock"))
	if err != nil {
		t.Fatal(err)
	}
	daemon := &httptest.Server{Listener: l, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		reached = append(reached, r.Method+" "+r.RequestURI+" "+string(body))
		io.WriteString(w, "ok")
	})}}
	daemon.Start()
	defer daemon.Close()

	filtered, err := net.Listen("unix", filepath.Join(dir, "filtered.sock"))
	if err != nil {
		t.Fatal(err)
	}
	var blocked []string
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() {
		done <- Serve(ctx, filtered, filepath.Join(dir, "docker.sock"), func(method, path string) { blocked = append(blocked, method+" "+path) })
	}()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", filepath.Join(dir, "filtered.sock"))
	}}}
	do := func(request string, header http.Header) (int, string) {
		method, uri, _ := strings.Cut(request, " ")
		req, err := http.NewRequest(method, "http://docker", strings.NewReader("body"))
		if err != nil {
			t.Fatal(err)
		}
		req.URL.Opaque = uri // sent as it is
		req.Header = header
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(request, err)
		}
		defer res.Body.Close()
		data, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(data)
	}

	good := []string{
		"GET /_ping", "GET /v1.47/version", "GET /v1.47/images/json?all=1", "GET /v1.47/images/ghcr.io/example-org/api:1.2/json",
		"POST /v1.47/images/create?fromImage=alpine&tag=3", "POST /v1.47/images/localhost:5000/a_b/c/push?tag=x", "POST /v1.47/images/create?fromSrc=-&repo=x", "DELETE /v1.47/images/sha256:0123abcd",
		"GET /v1.47/distribution/docker.io/library/alpine@sha256:0123/json", "GET /containers/json",
	}
	for _, r := range good {
		if code, body := do(r, nil); code != 200 || body != "ok" {
			t.Errorf("%s: %d %s", r, code, body)
		}
	}
	var want []string
	for _, r := range good {
		want = append(want, r+" body")
	}
	if !slices.Equal(reached, want) {
		t.Errorf("reached %q", reached)
	}

	reached = nil
	bad := []string{
		"POST /v1.47/containers/create", "POST /containers/create", "POST /v1.47/containers/x/start", "POST /v1.47/containers/x/exec", "POST /v1.47/exec/x/start",
		"POST /v1.47/build?remote=x", "POST /session", "POST /v1.47/grpc", "POST /v1.47/plugins/pull", "POST /v1.47/swarm/init", "POST /v1.47/volumes/create",
		"POST /v1.47/networks/create", "POST /v1.47/commit", "GET /v1.47/containers/x/json", "GET /v1.47/containers/x/archive?path=/", "PUT /v1.47/containers/x/archive",
		"POST /v1.47/images/../containers/create", "POST /v1.47/images/%2e%2e/containers/create", "POST /v1.47/images/x/..%2fcontainers/create",
		"POST //containers/create", "POST /v1.47//images/create", "POST /v1.47/images/create/", "POST /v1.47/./images/create", "POST /v1.47/images/x%2Fpush",
		"POST /v1.47/images/create?fromSrc=http://168.63.129.16/x", "POST /v1.47/images/create?fromSrc=-&fromSrc=http://x", "POST /v1.47/images/create?fromSrc=%ZZ",
		"PUT /v1.47/images/create", "GET /v1.47/unknown", "GET /", "POST /v1/images/create", "GET /debug/pprof/",
	}
	for _, r := range bad {
		if code, body := do(r, nil); code != 403 && code != 400 {
			t.Errorf("%s: %d %s", r, code, body)
		}
	}
	if code, body := do("GET /_ping", http.Header{"Connection": {"Upgrade"}, "Upgrade": {"h2c"}}); code != 403 {
		t.Errorf("upgrade: %d %s", code, body)
	}
	for _, kind := range []string{"application/x-www-form-urlencoded", "Application/X-WWW-Form-Urlencoded; charset=utf-8", "multipart/form-data; boundary=x"} {
		if code, body := do("POST /images/create", http.Header{"Content-Type": {kind}}); code != 403 {
			t.Errorf("%s: %d %s", kind, code, body)
		}
	}
	if len(reached) != 0 {
		t.Errorf("reached %q", reached)
	}
	if len(blocked) != len(bad)+4 {
		t.Errorf("%d of %d were reported: %q", len(blocked), len(bad)+4, blocked)
	}
	for r, want := range map[string]string{"POST /v1.47/containers/create": "doesn't allow containers", "POST /v1.47/build": "BUILDX_BUILDER", "POST /swarm/init": "this Docker request"} {
		if _, body := do(r, nil); !strings.Contains(body, want) {
			t.Errorf("%s: %s", r, body)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
