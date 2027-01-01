package monitor

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/runnerlog"
)

// The job used by these tests:
//
//	second 0   setup; the service container "web" is created at second 1
//	second 10  step 1 "Install"  runs process 100
//	second 20  step 2 "Test"     runs process 200
//	second 30  step 3 "Deploy"   runs process 300
var base = time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)

func sec(s float64) time.Time { return base.Add(time.Duration(s * float64(time.Second))) }

func newJob(t *testing.T) *Monitor {
	t.Helper()
	l := runnerlog.New()
	line := func(s int, source, msg string) {
		l.Line(fmt.Sprintf("[%s INFO %s] %s", sec(float64(s)).Format("2006-01-02 15:04:05Z"), source, msg), time.Time{})
	}
	line(0, "JobRunner", "start")
	for i, name := range []string{"Install", "Test", "Deploy"} {
		line(10*(i+1), "StepsRunner", "Processing step: DisplayName='"+name+"'")
		line(10*(i+1), "ProcessInvokerWrapper", fmt.Sprintf("Process started with process id %d, waiting for process exit.", 100*(i+1)))
	}
	return New(l, sec(5), []int{50})
}

func proc(pid int, binary string, start float64) Process {
	return Process{ExecID: fmt.Sprint(pid), PID: pid, Binary: binary, Start: sec(start)}
}

func in(container string, p Process) Process {
	p.Container = container
	return p
}

var (
	worker     = proc(50, "/home/runner/bin/Runner.Worker", -60)
	dockerd    = proc(60, "/usr/bin/dockerd", -90)
	containerd = proc(61, "/usr/bin/containerd", -90)
	shim       = proc(62, "/usr/bin/containerd-shim-runc-v2", 0)
	systemd    = proc(1, "/usr/lib/systemd/systemd", -99)
)

const (
	webID   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	appID   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	unknown = "ccccccccccccccccccccccccccccccc"
)

func TestOrigin(t *testing.T) {
	m := newJob(t)
	m.AddContainer(Container{ID: webID, Name: "web", Image: "nginx", Created: sec(1), Started: sec(2)})
	m.AddContainer(Container{ID: appID, Name: "app", Image: "app", Created: sec(12), Started: sec(18)})
	// Step 1 ran "docker run" from second 11 to 40, so it overlaps step 2.
	m.DockerClient(sec(11), Chain{proc(101, "/usr/bin/docker", 11), proc(100, "/usr/bin/bash", 10), worker, systemd})
	m.Exit(sec(40), 101, "101")
	// Step 3 ran "docker exec" at second 33.
	m.DockerClient(sec(33), Chain{proc(301, "/usr/bin/docker", 33), proc(300, "/usr/bin/bash", 30), worker, systemd})
	m.Exit(sec(36), 301, "301")

	tests := []struct {
		name   string
		time   float64
		chain  Chain
		source Source
		steps  []int
		method Method
		image  string
	}{
		{"child of a step", 11, Chain{proc(105, "/usr/bin/curl", 11), proc(100, "/usr/bin/bash", 10), worker, systemd},
			SourceStep, []int{1}, MethodProcess, ""},
		{"the step's own process", 21, Chain{proc(200, "/usr/bin/node", 20), worker, systemd},
			SourceStep, []int{2}, MethodProcess, ""},
		{"left running by an earlier step", 35, Chain{proc(106, "/usr/bin/nc", 11), proc(100, "/usr/bin/bash", 10), worker, systemd},
			SourceStep, []int{1}, MethodProcess, ""},
		{"started by the runner but not in its log", 26, Chain{proc(999, "/usr/bin/tar", 25), worker, systemd},
			SourceStep, []int{2}, MethodTime, ""},
		{"process ID reused much later", 500, Chain{proc(100, "/usr/bin/x", 500), systemd},
			SourceSystem, nil, "", ""},
		{"the runner", 26, Chain{worker, systemd}, SourceRunner, nil, "", ""},
		{"a VM service", 26, Chain{proc(70, "/usr/sbin/chronyd", -90), systemd}, SourceSystem, nil, "", ""},

		{"container command", 35, Chain{in(appID[:31], proc(500, "/app", 18)), shim, systemd},
			SourceContainer, []int{1}, MethodClient, "app"},
		{"service container", 25, Chain{in(webID[:31], proc(501, "/usr/sbin/nginx", 2)), shim, systemd},
			SourceContainer, []int{0}, MethodTime, "nginx"},
		{"docker exec in a service container", 34, Chain{in(webID[:31], proc(502, "/usr/bin/curl", 34)), in(webID[:31], proc(503, "/bin/sh", 33.5)), shim, systemd},
			SourceContainer, []int{1, 3}, MethodClient, "nginx"},
		{"container without a known name", 41, Chain{in(unknown, proc(504, "/x", 41)), shim, systemd},
			SourceContainer, []int{3}, MethodTime, ""},
		{"podman container under a step", 22, Chain{in(unknown, proc(505, "/x", 22)), proc(200, "/usr/bin/podman", 20), worker, systemd},
			SourceContainer, []int{2}, MethodProcess, ""},

		{"image pull", 12, Chain{dockerd, systemd}, SourceDocker, []int{1}, MethodClient, ""},
		{"image build step", 13, Chain{proc(506, "/bin/wget", 13), proc(507, "/bin/sh", 13), proc(508, "/usr/bin/runc", 13), dockerd, systemd},
			SourceDocker, []int{1}, MethodClient, ""},
		{"daemon with no client", 41, Chain{containerd, systemd}, SourceDocker, []int{3}, MethodTime, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := m.origin(sec(tt.time), tt.chain)
			image := ""
			if o.Container != nil {
				image = o.Container.Image
			}
			if o.Source != tt.source || !slices.Equal(o.Steps, tt.steps) || o.Method != tt.method || image != tt.image {
				t.Errorf("got %s %v %s %q, want %s %v %s %q", o.Source, o.Steps, o.Method, image, tt.source, tt.steps, tt.method, tt.image)
			}
		})
	}
}

// A process whose parent exits is given PID 1 as its parent, and reports only
// that once it runs a program.
func TestDetachedProcesses(t *testing.T) {
	m := newJob(t)
	bash := proc(100, "/usr/bin/bash", 10)
	clone := func(pid int, start float64) Process {
		p := proc(pid, "/usr/bin/bash", start)
		p.ExecID += "-clone"
		return p
	}
	// Step 1 runs bash, which forks 110 and exits. 110 then runs curl.
	m.Exec(sec(10), Chain{clone(100, 10), worker, systemd}, Start{File: "/usr/bin/x"})
	m.Exec(sec(12), Chain{clone(110, 11), bash, worker, systemd}, Start{File: "/usr/bin/x"})
	m.Exit(sec(11.5), 100, "100")
	curl := proc(110, "/usr/bin/curl", 12)
	// curl forks 111 and exits, and 111 runs a program after that.
	m.Exec(sec(14), Chain{clone(111, 13), curl, systemd}, Start{File: "/usr/bin/x"})
	m.Exit(sec(13.5), 110, "110")
	// A VM service forks 112, which runs a program too.
	m.Exec(sec(14), Chain{clone(112, 13), systemd}, Start{File: "/usr/bin/x"})
	fake := proc(110, "/tmp/Runner.Worker", 12)

	for _, tt := range []struct {
		name  string
		time  float64
		chain Chain
		steps []int
	}{
		{"detached", 22, Chain{curl, systemd}, []int{1}},
		{"detached twice", 22, Chain{proc(111, "/usr/bin/nc", 14), systemd}, []int{1}},
		{"child of a detached process", 22, Chain{proc(120, "/usr/bin/nc", 21), proc(111, "/usr/bin/nc", 14), systemd}, []int{1}},
		{"detached and named like the runner", 22, Chain{fake, systemd}, []int{1}},
		{"VM service", 22, Chain{proc(112, "/usr/bin/nc", 14), systemd}, nil},
		{"process ID reused by a VM service", 32, Chain{proc(110, "/usr/bin/nc", 30), systemd}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := m.origin(sec(tt.time), m.repair(tt.chain))
			want, method := SourceSystem, Method("")
			if tt.steps != nil {
				want, method = SourceStep, MethodProcess
			}
			if o.Source != want || !slices.Equal(o.Steps, tt.steps) || o.Method != method {
				t.Errorf("got %s %v %s, want %s %v %s", o.Source, o.Steps, o.Method, want, tt.steps, method)
			}
		})
	}

	// A new process with the same ID replaces the old one.
	m.Exec(sec(31), Chain{clone(110, 30.5), systemd}, Start{File: "/usr/bin/x"})
	if o := m.origin(sec(32), m.repair(Chain{proc(110, "/usr/bin/nc", 31), systemd})); o.Source != SourceSystem {
		t.Errorf("reused process ID: got %s %v", o.Source, o.Steps)
	}
}

func dest(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func step(n int, pid int, binary string) Chain {
	return Chain{proc(pid, binary, float64(10*n)), proc(100*n, "/usr/bin/bash", float64(10*n)), worker, systemd}
}

func TestReportGroupsConnections(t *testing.T) {
	m := newJob(t)
	for pid := 110; pid < 113; pid++ {
		m.Connect(sec(11), step(1, pid, "/usr/bin/curl"), Flow{Protocol: "tcp", Server: dest("198.51.100.1:443")})
	}
	m.Connect(sec(12), step(1, 110, "/usr/bin/curl"), Flow{Protocol: "tcp", Server: dest("198.51.100.1:443")})
	m.Connect(sec(21), step(2, 210, "/usr/bin/curl"), Flow{Protocol: "tcp", Server: dest("198.51.100.1:443")})
	m.Connect(sec(22), step(2, 210, "/usr/bin/curl"), Flow{Protocol: "udp", Server: dest("10.0.0.4:53")})
	r := m.Report(sec(60))
	if len(r.Connections) != 3 {
		t.Fatalf("got %d connections: %+v", len(r.Connections), r.Connections)
	}
	if c := r.Connections[0]; c.Count != 4 || !slices.Equal(c.Steps, []int{1}) || c.Internal {
		t.Errorf("first connection: %+v", c)
	}
	if c := r.Connections[2]; !c.Internal || c.Protocol != "udp" {
		t.Errorf("last connection: %+v", c)
	}
	if len(r.Gaps) != 0 {
		t.Errorf("unexpected gaps %v", r.Gaps)
	}
	if _, err := json.Marshal(r); err != nil {
		t.Error(err)
	}
}

func TestReportAlerts(t *testing.T) {
	m := newJob(t)
	system := Chain{proc(70, "/usr/sbin/tool", -90), systemd}
	m.Alert(sec(11), step(1, 110, "/usr/bin/head"), policy.AlertRunnerMemory, "process 50", false)
	m.Alert(sec(12), system, policy.AlertRunnerMemory, "process 50", false)
	m.Alert(sec(13), system, policy.AlertEBPF, "", false)
	m.Alert(sec(14), Chain{proc(71, "/usr/bin/runc", 14), shim, systemd}, policy.AlertEBPF, "", false)
	m.Alert(sec(21), step(2, 210, "/usr/bin/cat"), policy.AlertCredentials, "/home/runner/.aws/credentials", false)
	m.Alert(sec(22), step(2, 211, "/usr/bin/bpftool"), policy.AlertEBPF, "", true)
	m.Alert(sec(22), step(2, 211, "/usr/bin/bpftool"), policy.AlertEBPF, "", true)
	// Nobody knows who stops ci-guard, but it matters most.
	m.Tampering(sec(23), "the gateway stopped")
	m.Tampering(sec(-5), "monitoring stopped")
	r := m.Report(sec(60))
	var got []string
	for _, a := range r.Alerts {
		got = append(got, fmt.Sprintf("%s %s %v %v %v", a.Name, a.Source, a.Steps, a.High, a.Blocked))
	}
	want := []string{
		"tampering system [] true false", "runner-memory-access step [1] true false", "runner-memory-access system [] true false",
		"credential-access step [2] false false", "ebpf-load step [2] true true", "tampering step [2] true false",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := m.AlertCounts(), map[string]int{"runner-memory-access": 2, "credential-access": 1, "ebpf-load": 2, "tampering": 2}; !maps.Equal(got, want) {
		t.Errorf("counts %v, want %v", got, want)
	}
	summary := r.Markdown()
	for _, want := range []string{
		"**Loaded an eBPF program into the kernel** (blocked)", "the gateway stopped",
		"| VM service | <code>tool</code> |", "| Unknown | <code>unknown</code> | <code>monitoring stopped</code> |",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("no %q in:\n%s", want, summary)
		}
	}
}

func TestExpectedAlerts(t *testing.T) {
	m := newJob(t)
	m.SetPolicy(ReportPolicy{Mode: policy.ModeEnforce}, &policy.Effective{Mode: policy.ModeEnforce, ExpectedAlerts: []policy.ExpectedAlert{
		{Alert: policy.AlertCredentials, Program: "cat", Reason: "it <b>copies</b> the file"},
		{Alert: policy.AlertNewDestination, Detail: "*.example.com", Reason: "a mirror"},
	}})
	raised := map[string]string{}
	m.OnAlert(func(a ReportAlert) { raised[a.Detail] = a.Expected })
	m.Alert(sec(21), step(2, 210, "/usr/bin/cat"), policy.AlertCredentials, "/home/runner/.npmrc", false)
	m.Alert(sec(21), step(2, 210, "/usr/bin/cat"), policy.AlertCredentials, "/home/runner/.npmrc", false)
	m.Alert(sec(22), step(2, 211, "/usr/bin/head"), policy.AlertCredentials, "/home/runner/.netrc", true)
	for i, name := range []string{"eu.example.com", "evil.example"} {
		f := flow(fmt.Sprintf("127.0.0.1:%d", 4001+i), stub)
		m.DNSSend(sec(23), step(2, 212, "/usr/bin/curl"), f)
		m.Lookup(lookup1(23, f, name, fmt.Sprintf("192.0.2.%d", i+1)))
		m.Connect(sec(24), step(2, 212, "/usr/bin/curl"), Flow{Protocol: "tcp", Server: dest(fmt.Sprintf("192.0.2.%d:443", i+1))})
	}
	m.SetBaseline(&Baseline{Runs: 5, Needed: 5, New: []string{"eu.example.com", "evil.example"}})
	r := m.Report(sec(60))
	list := func(alerts []ReportAlert) (out []string) {
		for _, a := range alerts {
			out = append(out, fmt.Sprintf("%s %s ×%d %s", a.Name, a.Detail, a.Count, a.Expected))
		}
		return out
	}
	if got, want := list(r.Alerts), []string{"credential-access /home/runner/.netrc ×1 ", "new-destination evil.example ×1 "}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	if got, want := list(r.ExpectedAlerts), []string{"credential-access /home/runner/.npmrc ×2 it <b>copies</b> the file", "new-destination eu.example.com ×1 a mirror"}; !slices.Equal(got, want) {
		t.Errorf("expected: got %q", got)
	}
	if got, want := raised, map[string]string{"/home/runner/.npmrc": "it <b>copies</b> the file", "/home/runner/.netrc": ""}; !maps.Equal(got, want) {
		t.Errorf("raised %q", got)
	}
	if got, want := m.AlertCounts(), map[string]int{"credential-access": 1}; !maps.Equal(got, want) {
		t.Errorf("counts %v", got)
	}
	reasons := 0
	for _, e := range r.Events(sec(60)) {
		if e.Alert != nil && e.Alert.Expected != "" {
			reasons++
		}
	}
	if reasons != 2 {
		t.Errorf("%d events have a reason", reasons)
	}
	md := r.Markdown()
	for _, want := range []string{"2 alerts", "Alerts that the policy expects (2)", "| Alert | Step | Program | Detail | Reason |", "it &#60;b&#62;copies"} {
		if !strings.Contains(md, want) {
			t.Errorf("no %q in:\n%s", want, md)
		}
	}
}

func TestAlertsAreNotCrowdedOut(t *testing.T) {
	m := newJob(t)
	e := policy.StrictDefault()
	e.ExpectedAlerts = []policy.ExpectedAlert{{Alert: policy.AlertRiskySetting, Detail: "expected *", Reason: "a test"}}
	m.SetPolicy(ReportPolicy{Mode: policy.ModeEnforce}, &e)
	raised := make(map[string]int)
	m.OnAlert(func(a ReportAlert) {
		if a.Expected == "" {
			raised[a.Name]++
		}
	})
	chain := Chain{proc(101, "/usr/bin/cat", 11), proc(100, "/usr/bin/bash", 10), worker, systemd}
	alert := func(name, detail string) { m.Alert(sec(12), chain, name, detail, false) }
	for i := range maxAlerts + reservedAlerts {
		alert(policy.AlertRiskySetting, fmt.Sprint("expected ", i))
	}
	if n := len(m.alerts); n != maxAlerts {
		t.Fatalf("kept %d alerts", n)
	}
	// An alert has a place even if all others of its name were expected.
	alert(policy.AlertRiskySetting, "another")
	alert(policy.AlertRunnerMemory, "")
	for i := range 2 * reservedAlerts {
		alert(policy.AlertCredentials, fmt.Sprint(i))
	}
	// The policy server hears how many there were, also of those without a place.
	counts := m.AlertCounts()
	for name, want := range map[string]int{
		policy.AlertRiskySetting: 1,
		policy.AlertRunnerMemory: 1,
		policy.AlertCredentials:  2 * reservedAlerts,
	} {
		if raised[name] != want || counts[name] != want {
			t.Errorf("%s: raised %d and counted %d, want %d", name, raised[name], counts[name], want)
		}
	}
	r := m.Report(sec(60))
	kept := make(map[string]int)
	for _, a := range r.Alerts {
		kept[a.Name]++
	}
	if want := map[string]int{policy.AlertRiskySetting: 1, policy.AlertRunnerMemory: 1, policy.AlertCredentials: reservedAlerts}; !maps.Equal(kept, want) || len(r.ExpectedAlerts) != maxAlerts {
		t.Errorf("the report has %v, and %d that were expected", kept, len(r.ExpectedAlerts))
	}
	const some = "The job raised more alerts than the agent keeps, so the details of some are missing."
	if want := []string{some, "Not kept: 100 more credential-access alerts.", "Not kept: 100 more risky-setting alerts that the policy expects."}; !slices.Equal(r.Gaps, want) {
		t.Errorf("gaps: %q", r.Gaps)
	}
	// Each new text would be another event for the policy server.
	if p := m.Partial(sec(60)); !slices.Equal(p.Gaps, []string{some}) {
		t.Errorf("gaps while the job runs: %q", p.Gaps)
	}
}

func TestLimitsAreReported(t *testing.T) {
	m := newJob(t)
	c := step(1, 110, "/usr/bin/nmap")
	for i := range maxConnections + 5 {
		m.Connect(sec(11), c, Flow{Protocol: "tcp", Server: netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 16), byte(i >> 8)}), uint16(i&0xff)+1)})
	}
	r := m.Report(sec(60))
	if len(r.Connections) != maxConnections || len(r.Gaps) != 1 {
		t.Errorf("%d connections, gaps %v", len(r.Connections), r.Gaps)
	}
	if s := r.Markdown(); len(s) > 1<<20 || !strings.Contains(s, "more connections not shown") || !strings.Contains(s, "incomplete") {
		t.Errorf("summary is %d bytes", len(s))
	}
}

func TestMissingRunnerLogIsReported(t *testing.T) {
	r := New(runnerlog.New(), sec(0), nil).Report(sec(1))
	if len(r.Gaps) != 1 || !strings.Contains(r.Gaps[0], "runner's log") {
		t.Errorf("gaps %v", r.Gaps)
	}
}

// A step chooses its own names, paths and arguments, so none of them may add
// links, HTML, mentions or table cells to the summary.
func TestMarkdownIsEscaped(t *testing.T) {
	const evil = "a|b\n| x | [l](https://evil.example) <img src=x> ![i](u) `c` @octocat **b** &lt; </code>"
	l := runnerlog.New()
	l.Line("[2026-01-02 10:00:10Z INFO StepsRunner] Processing step: DisplayName='"+strings.ReplaceAll(evil, "\n", " ")+"'", time.Time{})
	l.Line("[2026-01-02 10:00:10Z INFO ProcessInvokerWrapper] Process started with process id 100, waiting for process exit.", time.Time{})
	m := New(l, sec(0), []int{50})
	p := proc(100, "/tmp/"+evil, 10)
	p.Args = evil
	m.Connect(sec(11), Chain{p, worker}, Flow{Protocol: evil, Server: dest("198.51.100.1:443")})
	m.Alert(sec(11), Chain{p, worker}, policy.AlertCredentials, evil, false)
	m.Gap(evil)
	s := m.Report(sec(60)).Markdown()
	for _, bad := range []string{"<img", "](", "`c`", "@octocat", "**b**", "&lt;", "https://", "a|b"} {
		if strings.Contains(s, bad) {
			t.Errorf("summary contains %q", bad)
		}
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "| ") && !slices.Contains([]int{4, 5}, strings.Count(line, "|")) {
			t.Errorf("wrong number of cells: %s", line)
		}
	}
}
