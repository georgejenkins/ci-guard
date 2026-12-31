package agent

import (
	"context"
	"encoding/json"
	"errors"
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
	proc := fakeProc(t,
		"1 /usr/lib/systemd/systemd",
		"40 "+root+"/bin/Runner.Listener "+root+"/_diag/Runner_1.log",
		"50 "+root+"/bin/Runner.Worker "+root+"/_diag/Worker_1-utc.log",
		"60 /usr/bin/bash",
	)
	if err := os.WriteFile(filepath.Join(proc, "50", "status"), []byte("Name:\tRunner.Worker\nPid:\t50\nPPid:\t40\nTracerPid:\t0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := findRunner(proc)
	if err != nil {
		t.Fatal(err)
	}
	if r.parent != root+"/bin/Runner.Listener" {
		t.Errorf("the parent is %q", r.parent)
	}
	if !slices.Equal(r.pids, []int{40, 50}) || r.root != root || r.exe != root+"/bin/Runner.Worker" || r.log != root+"/_diag/Worker_1-utc.log" {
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
	inspected := 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		time.Sleep(50 * time.Millisecond)
		fmt.Fprintf(w, `{"Action":"create","Actor":{"ID":"%s","Attributes":{"image":"app","name":"new","password":"hunter2"}},"timeNano":%d}`+"\n", created, time.Now().UnixNano())
		fmt.Fprintf(w, `{"Type":"network","Action":"connect","Actor":{"ID":"net","Attributes":{"container":"%s"}},"timeNano":1}`+"\n", existing)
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
		address := "172.18.0.2"
		if inspected++; inspected > 1 {
			address = "172.19.0.2"
		}
		fmt.Fprintf(w, `{"NetworkSettings":{"Networks":{"a":{"IPAddress":"%s","GlobalIPv6Address":""}}},"Name":"/web","Created":"2026-01-02T10:00:00Z","State":{"StartedAt":"2026-01-02T10:00:01Z"},"Config":{"Image":"nginx","Env":["TOKEN=hunter2"]}}`, address)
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
		m.Connect(time.Now(), monitor.Chain{{ExecID: id, Binary: "/x", Start: time.Now(), Container: id[:31]}}, monitor.Flow{Protocol: "tcp", Server: netip.MustParseAddrPort("198.51.100.1:443")})
	}
	// Both addresses belong to the container, so lookups from them do too.
	now := time.Now()
	for i, address := range []string{"172.18.0.2", "172.19.0.2"} {
		m.DNSSend(now, monitor.Chain{{ExecID: existing, Binary: "/x", Start: now, Container: existing[:31]}}, monitor.Flow{Protocol: "udp", Client: netip.MustParseAddrPort("127.0.0.1:1"), Server: netip.MustParseAddrPort("127.0.0.11:53")})
		m.DNSSend(now, monitor.Chain{{ExecID: "other", Binary: "/y", Start: now, Container: created[:31]}}, monitor.Flow{Protocol: "udp", Client: netip.MustParseAddrPort("127.0.0.1:1"), Server: netip.MustParseAddrPort("127.0.0.11:53")})
		f := monitor.Flow{Protocol: "udp", Client: netip.AddrPortFrom(netip.MustParseAddr(address), 7), Server: netip.MustParseAddrPort("8.8.8.8:53")}
		m.DNSSend(now, monitor.Chain{{ExecID: "d", Binary: "/usr/bin/dockerd", Start: now}}, f)
		m.Lookup(monitor.Lookup{Time: now, Flow: f, Name: fmt.Sprint(i, ".example"), Type: "A"})
	}
	r := m.Report(time.Now())
	if len(r.Lookups) != 2 || r.Lookups[0].Container != "web" || r.Lookups[1].Container != "web" {
		t.Errorf("got %+v", r.Lookups)
	}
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

// The report must not wait for a health check that is still waiting itself.
func TestCanaryBusy(t *testing.T) {
	a := &agent{canary: make(chan struct{}, 1), canaryBusy: make(chan struct{}, 1)}
	a.canaryBusy <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := a.sendCanary(ctx); !errors.Is(err, errLate) {
		t.Errorf("got %v", err)
	}
}

func TestRunnerTools(t *testing.T) {
	dir := t.TempDir()
	r := &runner{root: filepath.Join(dir, "cached/2.338.2")}
	for _, d := range []string{"cached/2.338.2", "cached/other", "cache/externals", "secret"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := r.tools(); got != "" {
		t.Errorf("without a folder: %q", got)
	}
	link := filepath.Join(r.root, "externals")
	for to, want := range map[string]string{"cache/externals": filepath.Join(dir, "cache/externals"), "secret": ""} {
		os.Remove(link)
		if err := os.Symlink(filepath.Join(dir, to), link); err != nil {
			t.Fatal(err)
		}
		if got := r.tools(); got != want {
			t.Errorf("a link to %s: got %q, want %q", to, got, want)
		}
	}
}
