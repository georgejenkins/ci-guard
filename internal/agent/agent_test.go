package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/georgejenkins/musical-spork/internal/monitor"
	"github.com/georgejenkins/musical-spork/internal/runnerlog"
)

// fakeProc makes a /proc with one process per entry: "pid exe [open file]".
func fakeProc(t *testing.T, procs ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, p := range procs {
		f := strings.Fields(p)
		fd := filepath.Join(dir, f[0], "fd")
		if err := os.MkdirAll(fd, 0o755); err != nil {
			t.Fatal(err)
		}
		os.Symlink(f[1], filepath.Join(dir, f[0], "exe"))
		os.Symlink("/dev/null", filepath.Join(fd, "0"))
		if len(f) > 2 {
			os.Symlink(f[2], filepath.Join(fd, "7"))
		}
	}
	return dir
}

func TestFindRunner(t *testing.T) {
	const root = "/home/runner/actions-runner/cached/2.339.0"
	r, err := findRunner(fakeProc(t,
		"1 /usr/lib/systemd/systemd",
		"40 "+root+"/bin/Runner.Listener "+root+"/_diag/Runner_1.log",
		"50 "+root+"/bin/Runner.Worker "+root+"/_diag/Worker_1-utc.log",
		"60 /usr/bin/bash",
	))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.pids, []int{40, 50}) || r.root != root || r.log != root+"/_diag/Worker_1-utc.log" {
		t.Errorf("got %+v", r)
	}

	for want, procs := range map[string][]string{
		"no Runner.Worker":   {"1 /usr/lib/systemd/systemd"},
		"more than one":      {"50 /a/bin/Runner.Worker /a/Worker_1.log", "51 /b/bin/Runner.Worker /b/Worker_1.log"},
		"no open Worker_*.l": {"50 /a/bin/Runner.Worker /a/other.log"},
	} {
		if _, err := findRunner(fakeProc(t, procs...)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}

func TestDockerContainers(t *testing.T) {
	const existing, created = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	socket := filepath.Join(t.TempDir(), "docker.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		time.Sleep(50 * time.Millisecond)
		fmt.Fprintf(w, `{"Action":"create","Actor":{"ID":"%s","Attributes":{"image":"app","name":"new","password":"hunter2"}},"timeNano":%d}`+"\n", created, time.Now().UnixNano())
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `[{"Id":"%s"},{"Id":"gone"}]`, existing)
	})
	mux.HandleFunc("GET /containers/{id}/json", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != existing {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, `{"Name":"/web","Created":"2026-01-02T10:00:00Z","State":{"StartedAt":"2026-01-02T10:00:01Z"},"Config":{"Image":"nginx","Env":["TOKEN=hunter2"]}}`)
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	defer srv.Close()

	m := monitor.New(runnerlog.New(), time.Now(), nil)
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- newDocker(socket, m).watch(ctx, ready) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	for id := range map[string]bool{existing: true, created: true} {
		m.Connect(time.Now(), monitor.Chain{{ExecID: id, Binary: "/x", Start: time.Now(), Container: id[:31]}}, "tcp", netip.MustParseAddrPort("198.51.100.1:443"))
	}
	r := m.Report(time.Now())
	var got []string
	for _, c := range r.Connections {
		got = append(got, c.Container+" "+c.Image)
	}
	slices.Sort(got)
	if want := []string{"new app", "web nginx"}; !slices.Equal(got, want) {
		t.Errorf("containers %q, want %q", got, want)
	}
	if b, _ := json.Marshal(r); strings.Contains(string(b), "hunter2") {
		t.Error("the report contains a container's environment or labels")
	}
}
