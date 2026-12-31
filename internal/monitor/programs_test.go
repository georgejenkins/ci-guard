package monitor

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

func TestProgramName(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	for in, want := range map[string]string{
		"/usr/bin/python3.12":                                                         "/usr/bin/python3.12",
		"/usr/bin/x86_64-linux-gnu-gcc-13":                                            "/usr/bin/x86_64-linux-gnu-gcc-13",
		"/usr/lib/gcc/x86_64-linux-gnu/13/cc1":                                        "/usr/lib/gcc/x86_64-linux-gnu/*/cc1",
		"/usr/lib/cargo/bin/coreutils/cat":                                            "/usr/lib/cargo/bin/coreutils/cat",
		"/opt/hostedtoolcache/node/22.11.0/x64/bin/node":                              "/opt/hostedtoolcache/node/*/x64/bin/node",
		"/usr/lib/jvm/temurin-17-jdk-amd64/bin/java":                                  "/usr/lib/jvm/temurin-*-jdk-amd64/bin/java",
		"/home/runner/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/go": "/home/runner/go/pkg/mod/golang.org/toolchain@*-go*.linux-amd64/go",
		"/home/runner/.cache/ms-playwright/chromium-1140/chrome-linux/chrome":         "/home/runner/.cache/ms-playwright/chromium-*/chrome-linux/chrome",
		"/home/runner/.npm/_npx/c85d7b5e21a45b5f/node_modules/.bin/cowsay":            "/home/runner/.npm/_npx/*/node_modules/.bin/cowsay",
		"/home/runner/work/_actions/actions/checkout/" + sha + "/run.sh":              "/home/runner/work/_actions/actions/checkout/*/run.sh",
		"/home/runner/work/api/api/target/debug/build/libc-0a1b2c3d4e5f6071/build":    "/home/runner/work/api/api/target/debug/build/libc-*/build",
		"/home/runner/work/api/api/target/debug/deps/api-0a1b2c3d4e5f6071":            "/home/runner/work/api/api/target/debug/deps/api-*",
		"/home/runner/work/api/api/e2e/deadbeef/run":                                  "/home/runner/work/api/api/e2e/deadbeef/run",
		"/home/runner/work/_temp/9428b9f9-7f59-4f7b-b579-feae42e057b5/x":              "/home/runner/work/_temp/*/x",
		"/tmp/go-build2517291/b001/exe/main":                                          "/tmp/go-build*/b*/exe/main",
		"/tmp/tmp.Ab12Cd34Ef":                                                         "/tmp/tmp.*",
		"/tmp/tmpk3x_9a2b/tool":                                                       "/tmp/tmp*/tool",
		"/tmp/_MEIabCdEf/lib/x":                                                       "/tmp/_MEI*/lib/x",
		"/tmp/pip-install-k3x9a2bq/setup":                                             "/tmp/pip-install-*/setup",
		"/tmp/my-project/build":                                                       "/tmp/my-project/build",
		"/tmp/evil":                                                                   "/tmp/evil",
		"/memfd:x (deleted)":                                                          "/memfd:x (deleted)",
		"/opt/ghp_" + strings.Repeat("a", 36) + "/x":                                  "/opt/***/x",
		"": "",
	} {
		if got := programName(in); got != want {
			t.Errorf("programName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPrograms(t *testing.T) {
	m := newJob(t)
	bash := func(n int) Process { return proc(100*n, "/usr/bin/bash", float64(10*n)) }
	// A process still has its old program when it starts another one.
	fork := func(pid int, p Process, start float64) Process {
		p.PID, p.ExecID, p.Start, p.Args = pid, fmt.Sprint(pid, "-fork"), sec(start), "-c plantedSecret"
		return p
	}
	m.Exec(sec(10), Chain{fork(100, worker, 10), worker}, Start{File: "/usr/bin/bash"})
	for i := range 3 {
		m.Exec(sec(11), Chain{fork(110+i, bash(1), 11), bash(1), worker}, Start{File: fmt.Sprintf("/tmp/go-build%d/b001/exe/main", i)})
	}
	make := proc(210, "/usr/bin/make", 20)
	m.Exec(sec(21), Chain{fork(220, make, 21), make, bash(2), worker}, Start{File: "/usr/bin/cc"})
	m.Exec(sec(21), Chain{fork(221, make, 21), make, bash(2), worker}, Start{File: "/usr/bin/cc"})
	// The same in another step, in a container and in an image build.
	m.Exec(sec(31), Chain{fork(310, bash(3), 31), bash(3), worker}, Start{File: "/usr/bin/cc"})
	m.AddContainer(Container{ID: appID, Name: "app", Image: "alpine:3", Created: sec(32), Started: sec(32)})
	sh := in(appID[:30], proc(320, "/bin/sh", 32))
	m.Exec(sec(33), Chain{fork(321, sh, 33), sh, shim, systemd}, Start{File: "/bin/busybox", Root: true})
	runc := proc(63, "/usr/bin/runc", 34)
	m.Exec(sec(34), Chain{runc, containerd, systemd}, Start{File: "/bin/sh"})
	// Others aren't the job's.
	m.Exec(sec(22), Chain{proc(70, "/usr/sbin/cron", 1), systemd}, Start{File: "/usr/bin/run-parts"})
	m.Exec(sec(22), Chain{proc(71, "/x", 1), systemd}, Start{File: ""})

	r := m.Report(sec(40))
	var got []string
	for _, p := range r.Programs {
		got = append(got, fmt.Sprintln(p.Steps, p.Source, p.Container, p.Program, "by", p.StartedBy, p.Count))
	}
	if want := []string{
		"[1] step  /usr/bin/bash by /home/runner/bin/Runner.Worker 1\n",
		"[1] step  /tmp/go-build*/b*/exe/main by /usr/bin/bash 3\n",
		"[2] step  /usr/bin/cc by /usr/bin/make 2\n",
		"[3] step  /usr/bin/cc by /usr/bin/bash 1\n",
		"[3] container app /bin/busybox by /bin/sh 1\n",
	}; !slices.Equal(got[:min(len(got), len(want))], want) {
		t.Errorf("got\n%s", strings.Join(got, ""))
	}
	if data, _ := json.Marshal(r); strings.Contains(string(data), "plantedSecret") {
		t.Error("the record has arguments")
	}
	names := r.StartedPrograms(sec(32))
	if want := []string{"/usr/bin/bash", "/tmp/go-build*/b*/exe/main", "/usr/bin/cc"}; !slices.Equal(names, want) {
		t.Errorf("got %q", names)
	}
	if names = r.StartedPrograms(sec(40)); !slices.Contains(names, "container:/bin/busybox") {
		t.Errorf("got %q", names)
	}
	programs := 0
	for _, e := range r.Events(sec(40)) {
		if e.Program != nil {
			programs++
			if count, _ := e.Version(); !e.Clean() || count != e.Program.Count || !slices.Equal(e.Steps(), e.Program.Steps) {
				t.Errorf("got %+v", e.Program)
			}
		}
	}
	if programs != len(r.Programs) {
		t.Errorf("%d events for %d programs", programs, len(r.Programs))
	}
	md := r.Markdown()
	for _, want := range []string{
		"<details><summary>Programs by step</summary>\n\n| Step | Programs |\n| --- | --- |\n| Install | " + code("/tmp/go-build*/b*/exe/main") + " ×3, " + code("/usr/bin/bash") + " |\n| Test | " + code("/usr/bin/cc") + " ×2 |\n",
		"<br>in container " + code("alpine:3") + " | " + code("/bin/busybox"),
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the summary lacks %q:\n%s", want, md)
		}
	}

	for i := range maxPrograms {
		m.Exec(sec(35), Chain{fork(400, bash(3), 35), bash(3), worker}, Start{File: fmt.Sprint("/opt/x/p", i)})
	}
	r = m.Report(sec(40))
	if len(r.Programs) > maxPrograms || !slices.ContainsFunc(r.Gaps, func(g string) bool { return strings.Contains(g, "different programs") }) {
		t.Errorf("%d programs, gaps %q", len(r.Programs), r.Gaps)
	}
	if n := len(r.Markdown()); n > maxSummary {
		t.Errorf("the summary has %d bytes", n)
	}
}

// The first program of a container is started by runc, before anything says
// which container it is.
func TestContainersFirstProgram(t *testing.T) {
	m := newJob(t)
	runc := func(pid int, at float64) Chain {
		return Chain{proc(pid, "/usr/bin/runc", at), shim, systemd}
	}
	m.AddContainer(Container{ID: webID, Name: "web", Image: "nginx", Created: sec(1), Started: sec(1)})
	m.AddContainer(Container{ID: appID, Name: "app", Image: "alpine:3", Created: sec(22), Started: sec(22.1)})
	m.Exec(sec(22), runc(500, 22), Start{File: "/usr/bin/runc", Root: true})
	m.Exec(sec(22.2), runc(500, 22), Start{File: "/bin/busybox", Root: true})
	m.Enter(sec(22.2), 500, appID[:31])
	// docker exec, with the events in the other order.
	m.Enter(sec(31), 501, webID[:31])
	m.Exec(sec(31), runc(501, 31), Start{File: "/usr/sbin/nginx", Root: true})
	// The same process ID later, in an image build, which has no container.
	m.Exec(sec(35), Chain{proc(500, "/usr/bin/buildkit-runc", 35), proc(80, "/usr/bin/buildkitd", 3), systemd}, Start{File: "/bin/sh"})
	// What the daemon runs for itself.
	m.Exec(sec(35), Chain{dockerd, systemd}, Start{File: "/usr/sbin/iptables", Root: true})
	m.Exec(sec(35), Chain{containerd, systemd}, Start{File: "/usr/bin/containerd-shim-runc-v2", Root: true})
	m.Exec(sec(35), Chain{proc(510, "/usr/bin/dockerd", 35), dockerd, systemd}, Start{File: "/usr/bin/runc", Root: true})
	// A step's own program with such a name.
	m.Exec(sec(36), Chain{proc(310, "/usr/bin/bash", 36), proc(300, "/usr/bin/bash", 30), worker}, Start{File: "/tmp/runc"})

	var got []string
	for _, p := range m.Report(sec(40)).Programs {
		got = append(got, fmt.Sprintln(p.Steps, p.Source, p.Container, p.Image, p.Program))
	}
	if want := []string{
		"[2] container app alpine:3 /bin/busybox\n",
		"[3] container web nginx /usr/sbin/nginx\n",
		"[3] docker   /bin/sh\n",
		"[3] step   /tmp/runc\n",
	}; !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, ""))
	}
}

func TestInstallerIsLeftOut(t *testing.T) {
	m := newJob(t)
	bash, installer := proc(200, "/usr/bin/bash", 20), proc(210, "/tmp/ci-guard-agent", 20)
	run := func(at float64, program string) {
		m.Exec(sec(at), Chain{proc(211, "/tmp/ci-guard-agent", at), installer, bash, worker}, Start{File: program, Root: true})
	}
	m.Installing(210)
	run(21, "/usr/bin/systemctl")
	m.Exec(sec(21), Chain{bash, worker}, Start{File: "/usr/bin/sleep"})
	m.Installed(sec(22))
	run(21.5, "/usr/bin/systemctl") // comes late
	run(23, "/usr/bin/evil")        // another process with the same ID
	var got []string
	for _, p := range m.Report(sec(30)).Programs {
		got = append(got, p.Program)
	}
	if want := []string{"/usr/bin/sleep", "/usr/bin/evil"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestNewPrograms(t *testing.T) {
	m := newJob(t)
	npm, sh := proc(210, "/opt/hostedtoolcache/node/22.1.0/x64/bin/npm", 20), proc(220, "/bin/sh", 20)
	chain := Chain{proc(230, "/bin/sh", 21), sh, npm, proc(200, "/usr/bin/bash", 20), worker}
	for _, name := range []string{"/usr/bin/curl", "/tmp/miner", "/usr/bin/cat"} {
		m.Exec(sec(21), chain, Start{File: name})
	}
	m.SetBaseline(&Baseline{Runs: 5, Needed: 5, ProgramRuns: 5, NewPrograms: []string{"/usr/bin/curl", "/tmp/miner", "/usr/bin/gone"}})
	r := m.Report(sec(30))
	var got []string
	for _, a := range r.Alerts {
		got = append(got, fmt.Sprintln(a.Name, a.Detail, "by", a.Program, a.Steps, a.Chain, a.High))
	}
	if want := []string{"new-program /tmp/miner by /bin/sh [2] [bash npm sh miner] false\n", "new-program /usr/bin/curl by /bin/sh [2] [bash npm sh curl] false\n"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	// One row for what the same program started.
	if md := r.Markdown(); !strings.Contains(md, "earlier runs didn't ×2 | Test | "+code("sh")+" | "+code("/tmp/miner")+", "+code("/usr/bin/curl")+" |") {
		t.Errorf("got\n%s", md)
	}
}

func TestRootGained(t *testing.T) {
	m := newJob(t)
	bash := proc(200, "/usr/bin/bash", 20)
	exploit := Chain{proc(210, "/home/runner/exploit", 21), bash, worker}
	var raised []ReportAlert
	m.OnAlert(func(a ReportAlert) { raised = append(raised, a) })
	m.Exec(sec(21), exploit, Start{File: "/usr/bin/id", Root: true}) // allowed so far
	m.WatchRoot(sec(22))
	m.Exec(sec(21), exploit, Start{File: "/usr/bin/id", Root: true}) // an event that comes late
	m.Exec(sec(23), exploit, Start{File: "/usr/bin/id"})
	m.Exec(sec(23), Chain{proc(1, "/usr/lib/systemd/systemd", 0)}, Start{File: "/usr/bin/id", Root: true})
	m.Exec(sec(23), Chain{in(appID[:30], proc(320, "/bin/sh", 22)), shim, systemd}, Start{File: "/bin/id", Root: true})
	if len(raised) != 0 {
		t.Fatalf("got %+v", raised)
	}
	m.Exec(sec(24), exploit, Start{File: "/usr/bin/sh", Root: true})
	if len(raised) != 1 || raised[0].Name != policy.AlertRootGained || !raised[0].High || raised[0].Detail != "/usr/bin/sh" ||
		!slices.Equal(raised[0].Steps, []int{2}) || !slices.Equal(raised[0].Chain, []string{"bash", "exploit"}) {
		t.Errorf("got %+v", raised)
	}
	// Another process of the same step does the same.
	m.Exec(sec(25), Chain{proc(211, "/home/runner/exploit", 25), bash, worker}, Start{File: "/usr/bin/sh", Root: true})
	if r := m.Report(sec(30)); len(raised) != 1 || len(r.Alerts) != 1 || r.Alerts[0].Count != 2 {
		t.Errorf("got %+v", r.Alerts)
	}
	if md := m.Report(sec(30)).Markdown(); !strings.Contains(md, "Test | "+code("bash › exploit")+" | "+code("/usr/bin/sh")) {
		t.Errorf("got\n%s", md)
	}
}

func TestHiddenPrograms(t *testing.T) {
	m := newJob(t)
	bash := proc(200, "/usr/bin/bash", 20)
	python := func(pid int) Chain { return Chain{proc(pid, "/usr/bin/python3.12", 21), bash, worker} }
	const ld = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
	m.Exec(sec(21), python(210), Start{Hidden: true})
	m.Exec(sec(21), python(211), Start{Hidden: true})
	m.Exec(sec(21), python(212), Start{Hidden: true, Blocked: true})
	m.Exec(sec(21), python(213), Start{File: "/tmp/miner (deleted)", Hidden: true, Blocked: true})
	m.Exec(sec(22), Chain{proc(214, "/usr/bin/bash", 22), bash, worker}, Start{File: ld})
	m.Exec(sec(22), Chain{proc(215, "/usr/bin/ldd", 22), bash, worker}, Start{File: ld})
	m.Exec(sec(22), Chain{proc(218, "/home/runner/.local/bin/uv", 22), bash, worker}, Start{File: ld})
	m.Loaded(sec(22.1), 218, "--version")
	m.Exec(sec(22), Chain{proc(219, "/usr/bin/dash", 22), bash, worker}, Start{File: ld})
	m.Loaded(sec(22.1), 219, "--library-path /tmp /tmp/miner --version")
	// The other way around, and with the number of a process that ended.
	m.Loaded(sec(22.1), 220, "--version")
	m.Exec(sec(22), Chain{proc(220, "/home/runner/.local/bin/uv", 22), bash, worker}, Start{File: ld})
	m.Loaded(sec(22.1), 221, "/tmp/miner")
	m.Exec(sec(22), Chain{proc(221, "/usr/bin/zsh", 22), bash, worker}, Start{File: ld})
	m.Loaded(sec(21), 222, "--version")
	m.Exec(sec(22), Chain{proc(222, "/usr/bin/fish", 22), bash, worker}, Start{File: ld})
	m.Exec(sec(22), Chain{proc(216, "/usr/bin/runc", 22), dockerd, systemd}, Start{Hidden: true}) // runc runs a copy of itself
	m.Exec(sec(22), python(217), Start{File: "/usr/bin/ld"})
	r := m.Report(sec(30))
	var alerts, programs []string
	for _, a := range r.Alerts {
		alerts = append(alerts, fmt.Sprint(a.Name, " ", a.Program, ": ", a.Detail, " ", a.Blocked, a.High, a.Count))
	}
	slices.Sort(alerts)
	if want := []string{
		"hidden-program /usr/bin/bash: the dynamic loader ran it false false 1",
		"hidden-program /usr/bin/dash: the dynamic loader ran it false false 1",
		"hidden-program /usr/bin/fish: the dynamic loader ran it false false 1",
		"hidden-program /usr/bin/python3.12: it ran from memory false false 2",
		"hidden-program /usr/bin/python3.12: it ran from memory true false 1",
		"hidden-program /usr/bin/python3.12: its file was deleted: /tmp/miner true false 1",
		"hidden-program /usr/bin/zsh: the dynamic loader ran it false false 1",
	}; !slices.Equal(alerts, want) {
		t.Errorf("got %q", alerts)
	}
	for _, p := range r.Programs {
		programs = append(programs, fmt.Sprint(p.Program, " ", p.Count))
	}
	slices.Sort(programs)
	if want := []string{"(in memory) 2", "/usr/bin/ld 1", ld + " 1", ld + " 1", ld + " 1", ld + " 1", ld + " 1", ld + " 2"}; !slices.Equal(programs, want) {
		t.Errorf("got %q", programs)
	}
	for _, p := range r.StartedPrograms(sec(30)) {
		if p == inMemory {
			t.Error("a program in memory is in the baseline")
		}
	}
	if md := r.Markdown(); !strings.Contains(md, "hides what it is") || !strings.Contains(md, code("its file was deleted: /tmp/miner")) {
		t.Errorf("got\n%s", md)
	}
}

func TestProgramsNotAllowed(t *testing.T) {
	m := newJob(t)
	bash := proc(200, "/usr/bin/bash", 20)
	sh := func(pid int) Chain { return Chain{proc(pid, "/usr/bin/bash", 21), bash, worker} }
	const ld = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
	m.Exec(sec(21), sh(210), Start{File: "/tmp/a.Xy12z3/evil", NotAllowed: true})
	m.Exec(sec(21), sh(211), Start{File: "/tmp/a.Zz98y7/evil", NotAllowed: true})
	m.Exec(sec(21), sh(212), Start{File: "/usr/bin/nc", NotAllowed: true, Blocked: true})
	m.Exec(sec(21), sh(213), Start{File: ld, NotAllowed: true, Blocked: true})
	m.Exec(sec(21), sh(214), Start{NotAllowed: true, Blocked: true})
	// The runner starts a step's shell itself, in a new process.
	m.Exec(sec(21), Chain{proc(215, "/home/runner/bin/Runner.Worker", 21), worker}, Start{File: "/usr/bin/sh", NotAllowed: true, Blocked: true})
	// A list isn't about containers and the VM's own services.
	m.Exec(sec(21), Chain{in(appID[:30], proc(320, "/bin/sh", 21)), shim, systemd}, Start{File: "/app", NotAllowed: true})
	m.Exec(sec(21), Chain{systemd}, Start{File: "/usr/lib/x", NotAllowed: true})
	r := m.Report(sec(30))
	var alerts []string
	for _, a := range r.Alerts {
		alerts = append(alerts, fmt.Sprint(a.Name, " ", a.Detail, " by ", a.Program, " ", a.Steps, " ", a.Blocked, " ", a.Count))
	}
	slices.Sort(alerts)
	if want := []string{
		"hidden-program its path is too long to read by /usr/bin/bash [2] true 1",
		"program-not-allowed /tmp/a.*/evil by /usr/bin/bash [2] false 2",
		"program-not-allowed /usr/bin/nc by /usr/bin/bash [2] true 1",
		"program-not-allowed /usr/bin/sh by /home/runner/bin/Runner.Worker [2] true 1",
		"program-not-allowed " + ld + " by /usr/bin/bash [2] true 1",
	}; !slices.Equal(alerts, want) {
		t.Errorf("got %q", alerts)
	}
	if md := r.Markdown(); !strings.Contains(md, "Started a program that the policy doesn't allow (blocked)") || !strings.Contains(md, "(enforce mode would block it) ×2") {
		t.Errorf("got\n%s", md)
	}
	if got := r.StartedPrograms(sec(30)); slices.Contains(got, "/usr/bin/nc") || slices.Contains(got, tooLong) || !slices.Contains(got, "/tmp/a.*/evil") {
		t.Errorf("got %q", got)
	}
}

func TestChainOf(t *testing.T) {
	m := newJob(t)
	var long Chain
	for i := range 12 {
		long = append(long, proc(300+i, "/bin/p"+string(rune('a'+i)), 30))
	}
	for _, tt := range []struct {
		chain Chain
		want  string
	}{
		{Chain{worker}, ""},
		{Chain{proc(210, "/bin/sh", 20), proc(209, "/bin/sh", 20), proc(200, "/usr/bin/bash", 20), worker}, "bash sh"},
		{append(slices.Clone(long), worker), "pl pk pj pi … pc pb pa"},
		{Chain{proc(210, "/bin/nc", 20), proc(200, "/bin/sh", 20), shim, systemd}, "sh nc"},
		{Chain{proc(210, "/tmp/tmp.Ab12Cd34Ef", 20), worker}, "tmp.*"},
	} {
		if got := strings.Join(m.chainOf(tt.chain), " "); got != tt.want {
			t.Errorf("got %q, want %q", got, tt.want)
		}
	}
}

func BenchmarkExec(b *testing.B) {
	m := newJob(new(testing.T))
	chain := Chain{proc(210, "/usr/bin/bash", 20), proc(200, "/usr/bin/bash", 20), worker, systemd}
	for b.Loop() {
		m.Exec(time.Now(), chain, Start{File: "/home/runner/work/api/api/node_modules/.bin/esbuild"})
	}
}

func TestIsRunnersNode(t *testing.T) {
	for path, want := range map[string]bool{
		"/home/runner/actions-runner/cached/*/externals/node*/bin/node":        true,
		"/home/runner/actions-runner/cached/2.338.2/externals/node24/bin/node": true,
		"/home/runner/actions-runner/extracted/externals/node*/bin/node":       true,
		"/opt/runner-cache/externals/node*/bin/node":                           true,
		"/opt/runner-cache/externals/node*/bin/miner":                          false,
		"/opt/runner-cache/externals/node*/x/bin/node":                         false,
		"/opt/runner-cache/node":                                               false,
		"/tmp/opt/runner-cache/externals/node*/bin/node":                       false,
		"/usr/local/bin/node":                                                  false,
		"container:/opt/runner-cache/externals/node*/bin/node":                 false,
	} {
		if got := IsRunnersNode(path); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
}
