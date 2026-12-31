package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/runnerlog"
)

// fakeServer keeps what an uploader sends.
type fakeServer struct {
	down          bool // don't answer
	lost          bool // keep the report, but don't answer
	full          bool
	fresh         []string
	freshPrograms []string
	number        int64
	last          bool
	events        map[string]monitor.Event
	dest          []string
	progs         []string
	posts         int
}

func (s *fakeServer) post(_ context.Context, r *api.EventsReport) (*api.EventsResponse, error) {
	if s.down {
		return nil, errors.New("down")
	}
	s.posts++
	if r.Number > s.number {
		s.number, s.last = r.Number, r.Last
		for _, e := range r.Events {
			if s.events == nil {
				s.events = make(map[string]monitor.Event)
			}
			s.events[e.ID] = e
		}
		s.dest = append(s.dest, r.Destinations...)
		s.progs = append(s.progs, r.Programs...)
	}
	if s.lost {
		return nil, errors.New("no answer")
	}
	return &api.EventsResponse{Full: s.full, Baseline: &monitor.Baseline{Runs: 5, Needed: 5, New: s.fresh, NewPrograms: s.freshPrograms}}, nil
}

// connections returns the counts of the connections that the server has.
func (s *fakeServer) connections() map[string]int {
	out := make(map[string]int)
	for _, e := range s.events {
		if e.Connection != nil {
			out[e.Connection.Address] = e.Connection.Count
		}
	}
	return out
}

func TestUpload(t *testing.T) {
	worker := monitor.Process{ExecID: "w", PID: 100, Binary: "/r/bin/Runner.Worker"}
	bash := monitor.Process{ExecID: "b", PID: 200, Binary: "/usr/bin/bash", Start: time.Now()}
	log := runnerlog.New()
	log.Line("["+time.Now().UTC().Add(-time.Minute).Format("2006-01-02 15:04:05Z")+" INFO StepsRunner] Processing step: DisplayName='Run x'", time.Now())
	m := monitor.New(log, time.Now(), []int{100})
	connect := func(address string, at time.Time) {
		m.Connect(at, monitor.Chain{bash, worker}, monitor.Flow{Protocol: "tcp", Server: netip.MustParseAddrPort(address)})
	}
	var found []string
	s := new(fakeServer)
	u := newUploader(m, s.post, func(_, d string, last bool) { found = append(found, fmt.Sprint(d, " ", last)) })
	send := func(last bool) error {
		now := time.Now()
		until := now.Add(-settle)
		if last {
			until = now.Add(time.Second)
		}
		return u.send(t.Context(), m.Partial(now), until, last)
	}
	long := time.Now().Add(-time.Minute)
	connect("203.0.113.1:8443", long)
	connect("203.0.113.2:8443", time.Now())
	if err := send(false); err != nil {
		t.Fatal(err)
	}
	if got := s.connections(); !reflect.DeepEqual(got, map[string]int{"203.0.113.1": 1}) || !slices.Equal(s.dest, []string{"203.0.113.1:8443"}) {
		t.Errorf("a connection that just began must wait: %v, %v", got, s.dest)
	}
	posts := s.posts
	if send(false); s.posts != posts {
		t.Error("sent again without a change")
	}

	// While the server is down, everything waits. If its answer is lost, it
	// gets the same report again.
	s.down = true
	connect("203.0.113.3:8443", long)
	if send(false) == nil || u.missing(m.Partial(time.Now())) != 2 {
		t.Errorf("missing %d", u.missing(m.Partial(time.Now())))
	}
	s.down, s.lost = false, true
	connect("203.0.113.4:8443", long)
	if send(false) == nil {
		t.Error("no error")
	}
	s.lost, s.fresh = false, []string{"203.0.113.3:8443"}
	if err := send(false); err != nil {
		t.Fatal(err)
	}
	if got := s.connections(); !reflect.DeepEqual(got, map[string]int{"203.0.113.1": 1, "203.0.113.3": 1, "203.0.113.4": 1}) || s.number != 3 {
		t.Errorf("got %v at number %d", got, s.number)
	}
	if !slices.Equal(found, []string{"203.0.113.3:8443 false"}) {
		t.Errorf("found %q", found)
	}

	// A count is sent when it has doubled, and at the end.
	for range 2 {
		connect("203.0.113.1:8443", long)
	}
	send(false)
	connect("203.0.113.1:8443", long)
	send(false)
	if got := s.connections()["203.0.113.1"]; got != 3 {
		t.Errorf("count %d", got)
	}
	s.fresh = append(s.fresh, "203.0.113.2:8443")
	if err := send(true); err != nil || !s.last {
		t.Errorf("at the end: %v, last %v", err, s.last)
	}
	if got := s.connections(); !reflect.DeepEqual(got, map[string]int{"203.0.113.1": 4, "203.0.113.2": 1, "203.0.113.3": 1, "203.0.113.4": 1}) {
		t.Errorf("at the end: %v", got)
	}
	// The answer can lead to an alert, which the server gets next.
	if n := u.missing(m.Partial(time.Now())); n != 1 {
		t.Errorf("missing %d", n)
	}
	send(true)
	if u.missing(m.Partial(time.Now())) != 0 || len(found) != 2 || found[1] != "203.0.113.2:8443 true" {
		t.Errorf("missing %d, found %q", u.missing(m.Partial(time.Now())), found)
	}
	r := m.Report(time.Now())
	if len(r.Alerts) != 2 || r.Alerts[0].Name != policy.AlertNewDestination || r.Alerts[0].Detail != "203.0.113.3:8443" || r.Alerts[0].Program != "/usr/bin/bash" || !slices.Equal(r.Alerts[0].Steps, []int{1}) {
		t.Errorf("alerts %+v", r.Alerts)
	}

	// Programs go to the server in the same way.
	m.Exec(long, monitor.Chain{bash, worker}, monitor.Start{File: "/usr/bin/curl"})
	m.Exec(long.Add(time.Second), monitor.Chain{bash, worker}, monitor.Start{File: "/tmp/evil"})
	s.freshPrograms = []string{"/tmp/evil"}
	send(true)
	send(true)
	if !slices.Equal(s.progs, []string{"/usr/bin/curl", "/tmp/evil"}) || len(found) != 3 || found[2] != "/tmp/evil true" {
		t.Errorf("programs %q, found %q", s.progs, found)
	}
	if r := m.Report(time.Now()); len(r.Alerts) != 3 || r.Alerts[2].Name != policy.AlertNewProgram || r.Alerts[2].Detail != "/tmp/evil" {
		t.Errorf("alerts %+v", r.Alerts)
	}

	// Alerts still go to a server that keeps nothing else of this job.
	s.full = true
	connect("203.0.113.5:8443", long)
	send(true)
	connect("203.0.113.6:8443", long)
	m.Alert(time.Now(), monitor.Chain{bash, worker}, policy.AlertEBPF, "", false)
	send(true)
	alerts := 0
	for _, e := range s.events {
		if e.Alert != nil && e.Alert.Name == policy.AlertEBPF {
			alerts++
		}
	}
	if got := s.connections(); alerts != 1 || got["203.0.113.5"] != 1 || got["203.0.113.6"] != 0 {
		t.Errorf("%d alerts, connections %v", alerts, got)
	}
	if gaps := m.Report(time.Now()).Gaps; !slices.ContainsFunc(gaps, func(g string) bool { return strings.Contains(g, "more events") }) {
		t.Errorf("gaps %q", gaps)
	}
}

// Many events go in several requests that the server accepts.
func TestLargeUpload(t *testing.T) {
	m := monitor.New(runnerlog.New(), time.Now(), []int{100})
	for i := range 5000 {
		m.Connect(time.Now().Add(-time.Minute), monitor.Chain{{ExecID: fmt.Sprint(i), PID: 1000 + i, Binary: fmt.Sprintf("/usr/bin/%d", i), Args: strings.Repeat("x", 300)}},
			monitor.Flow{Protocol: "tcp", Server: netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 8443)})
	}
	s := new(fakeServer)
	largest := 0
	u := newUploader(m, func(ctx context.Context, r *api.EventsReport) (*api.EventsResponse, error) {
		size := 0
		for _, e := range r.Events {
			size += len(fmt.Sprintf("%+v%+v", e, e.Connection))
		}
		largest = max(largest, size)
		if r.Last && s.posts < 2 {
			t.Error("the first request says that it is the last")
		}
		return s.post(ctx, r)
	}, func(string, string, bool) {})
	if err := u.send(t.Context(), m.Partial(time.Now()), time.Now(), true); err != nil {
		t.Fatal(err)
	}
	if len(s.connections()) != 5000 || s.posts < 3 || largest > api.MaxEvents || !s.last {
		t.Errorf("%d connections in %d requests of up to %d bytes", len(s.connections()), s.posts, largest)
	}
}

// If the policy server doesn't come back, the report says what it lacks.
func TestFlush(t *testing.T) {
	for _, down := range []bool{false, true} {
		log := runnerlog.New()
		log.Line("["+time.Now().UTC().Add(-time.Minute).Format("2006-01-02 15:04:05Z")+" INFO StepsRunner] Processing step: DisplayName='Run x'", time.Now())
		m := monitor.New(log, time.Now(), []int{100})
		s := &fakeServer{}
		a := &agent{log: io.Discard, monitor: m, uploads: newUploader(m, s.post, func(string, string, bool) {})}
		a.stopped.Store(true)
		connect := func(address string) {
			c := monitor.Chain{{ExecID: "c", PID: 300, Binary: "/usr/bin/curl"}, {ExecID: "w", PID: 100}}
			m.Connect(time.Now(), c, monitor.Flow{Protocol: "tcp", Server: netip.MustParseAddrPort(address)})
		}
		connect("203.0.113.1:443")
		if err := a.uploads.send(t.Context(), m.Partial(time.Now()), time.Now(), false); err != nil {
			t.Fatal(err)
		}
		s.down = down
		connect("203.0.113.2:443")
		connect("203.0.113.3:443")
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		a.flush(ctx)
		gaps, sent := m.Report(time.Now()).Gaps, len(s.connections())
		if down && (sent != 1 || !slices.Equal(gaps, []string{"2 events of this job never reached the policy server."})) {
			t.Errorf("without the server: %d connections, %q", sent, gaps)
		}
		if !down && (sent != 3 || len(gaps) != 0 || !s.last) {
			t.Errorf("with the server: %d connections, %q", sent, gaps)
		}
	}
}

func TestMoment(t *testing.T) {
	m := &moment{at: 100, there: map[int]bool{1: true}}
	for _, c := range []struct {
		pid   int
		start uint64
		want  bool
	}{{1, 99, true}, {2, 99, true}, {1, 100, true}, {2, 100, false}, {2, 101, false}} {
		if got := m.before(c.pid, process{start: c.start}); got != c.want {
			t.Errorf("process %d from %d: got %v", c.pid, c.start, got)
		}
	}
	// The same clock as that of a process.
	c := exec.Command("sleep", "10")
	before, err := uptime()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	after, _ := uptime()
	if p, ok := readProcess(c.Process.Pid); !ok || p.start < before || p.start > after {
		t.Errorf("started at %d, not between %d and %d", p.start, before, after)
	}
}

func TestStopJob(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root, to start processes as another user")
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	os.Chmod(filepath.Dir(dir), 0o755)
	// The worker starts a step, which leaves a process behind that has another
	// parent, and one with another user.
	const uid = 54321
	script := filepath.Join(dir, "worker")
	os.WriteFile(script, []byte("#!/bin/bash\nbash -c 'sleep 301 & setsid setpriv --reuid "+fmt.Sprint(uid)+" --clear-groups sleep 302 & wait' &\n(setsid sleep 303 &)\nsleep 304 &\necho ready\nwait\nsleep 307 &\nwhile :; do wait; read -t 1 < /dev/zero; done\n"), 0o755)
	worker := exec.Command(script)
	out, _ := worker.StdoutPipe()
	if err := worker.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { worker.Process.Kill(); worker.Wait() }()
	defer exec.Command("pkill", "-f", "^sleep 30[1-7]$").Run()
	out.Read(make([]byte, 10))
	daemon := exec.Command("sleep", "305")
	daemon.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid}, Setsid: true}
	other := exec.Command("sleep", "306")
	for _, c := range []*exec.Cmd{daemon, other} {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { c.Process.Kill(); c.Wait() }()
	}
	alive := func() (list []string) {
		text, _ := exec.Command("ps", "-eo", "stat,args").Output()
		for line := range strings.Lines(string(text)) {
			if f := strings.Fields(line); len(f) == 3 && f[1] == "sleep" && strings.HasPrefix(f[2], "30") && f[0][0] != 'Z' {
				list = append(list, f[2])
			}
		}
		slices.Sort(list)
		return list
	}
	for end := time.Now().Add(5 * time.Second); len(alive()) < 6 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	if got := alive(); len(got) != 6 {
		t.Fatalf("started %q", got)
	}
	m := monitor.New(runnerlog.New(), time.Now(), []int{worker.Process.Pid})
	// Tetragon saw the process that lost its parent.
	pids, _ := exec.Command("pgrep", "-f", "^sleep 303").Output()
	var orphan int
	fmt.Sscan(string(pids), &orphan)
	m.Exec(time.Now(), monitor.Chain{{ExecID: "o", PID: orphan, Start: time.Now()}, {ExecID: "w", PID: worker.Process.Pid}}, monitor.Start{File: "/usr/bin/x"})
	a := &agent{log: io.Discard, monitor: m, runner: &runner{pids: []int{worker.Process.Pid}, worker: worker.Process.Pid, uid: uid}, guard: []int{os.Getpid()}, killOn: []string{policy.AlertRunnerMemory}}
	m.OnAlert(a.raised)
	chain := monitor.Chain{{ExecID: "x", PID: 7, Binary: "/usr/bin/evil"}, {ExecID: "w", PID: worker.Process.Pid}}
	m.Alert(time.Now(), chain, policy.AlertEBPF, "", false)
	time.Sleep(200 * time.Millisecond)
	if h := a.getHealth(); h.Stopped != "" || len(alive()) != 6 {
		t.Fatalf("stopped for another alert: %+v", h)
	}
	m.Alert(time.Now(), chain, policy.AlertRunnerMemory, "process 100", true)
	// The runner's next step may run.
	want := []string{"306", "307"}
	for end := time.Now().Add(5 * time.Second); !slices.Equal(alive(), want) && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	time.Sleep(200 * time.Millisecond)
	if got := alive(); !slices.Equal(got, want) {
		t.Errorf("left: %q", got)
	}
	if err := worker.Process.Signal(syscall.Signal(0)); err != nil {
		t.Error("the runner was stopped too")
	}
	h := a.getHealth()
	if h.Stopped != policy.AlertRunnerMemory || len(h.Problems) != 1 || !strings.Contains(h.Problems[0], "runner-memory-access: process 100, by evil") {
		t.Errorf("got %+v", h)
	}
	if r := a.healthReport(); r.Stopped != policy.AlertRunnerMemory {
		t.Errorf("got %+v", r)
	}
}
