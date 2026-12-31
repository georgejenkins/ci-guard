package suggest

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/georgejenkins/musical-spork/internal/monitor"
	"github.com/georgejenkins/musical-spork/internal/policy"
)

func step(source monitor.Source, program string) monitor.ReportOrigin {
	return monitor.ReportOrigin{Steps: []int{1}, Source: source, Program: "/usr/bin/" + program}
}

func connection(program, protocol, address string, port uint16, blocked bool, hosts ...string) monitor.Event {
	return monitor.Event{Connection: &monitor.ReportConnection{ReportOrigin: step(monitor.SourceStep, program), Protocol: protocol, Address: address, Port: port, Hosts: hosts, Blocked: blocked}}
}

func request(host, method, path string, blocked bool) monitor.Event {
	return monitor.Event{Request: &monitor.ReportRequest{ReportOrigin: step(monitor.SourceStep, "curl"), Host: host, Method: method, Path: path, Port: 443, Blocked: blocked}}
}

func lookup(name string) monitor.Event {
	return monitor.Event{Lookup: &monitor.ReportLookup{ReportOrigin: step(monitor.SourceStep, "dig"), Name: name}}
}

var named = monitor.Event{Step: &monitor.ReportStep{Index: 1, Name: "Run make\nmode: enforce # x"}}

func TestPolicy(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	system := connection("curl", "tcp", "1.1.1.1", 443, false, "ubuntu.example.com")
	system.Connection.Source = monitor.SourceSystem
	inside := connection("curl", "tcp", "10.0.0.1", 443, false, "db.example.com")
	inside.Connection.Internal = true
	jobs := []Job{
		{Run: "1", Event: "push", Repository: "example-org/api", Time: day, Events: []monitor.Event{
			named, system, inside,
			connection("node", "tcp", "1.1.1.1", 443, false, "registry.npmjs.org"),
			lookup("registry.npmjs.org"),
			connection("curl", "tcp", "1.1.1.2", 443, false, "github.com"),
			request("github.com", "GET", "/actions/checkout", false),
			request("api.github.com", "GET", "/repos/other/x", false),
			connection("node", "tcp", "1.1.1.3", 443, false, "productionresultssa4.blob.core.windows.net"),
			connection("psql", "tcp", "1.1.1.4", 5432, false, "db.example.net"),
			connection("curl", "udp", "1.1.1.5", 443, false, "quic.example.net"),
			connection("curl", "tcp", "1.1.1.6", 443, false),
			connection("curl", "tcp", "1.1.1.7", 443, true, "webhook.site"),
			connection("curl", "tcp", "1.1.1.8", 443, false, "localname"),
			lookup("only.example.org"), lookup("bad\nmode: enforce\u202e.example.org"),
		}},
		{Run: "1", Event: "push", Repository: "example-org/api", Time: day, Events: []monitor.Event{connection("go", "tcp", "1.1.1.9", 443, false, "proxy.golang.org")}},
		{Run: "2", Event: "schedule", Repository: "example-org/api", Time: day.AddDate(0, 0, 3), Events: []monitor.Event{
			named, connection("npm", "tcp", "1.1.1.1", 443, false, "Registry.npmjs.org."),
			connection("curl", "tcp", "1.1.2.1", 443, false, "api.example.com"),
			request("api.example.com", "GET", "/v1/a", false), request("api.example.com", "POST", "/v1/token/***/x y", false), request("api.example.com", "PUT", "/v2", true),
			request("api.github.com", "POST", "/repos/example-org/other/issues", false), request("api.github.com", "GET", "/user", false),
		}},
	}
	match := &policy.Match{RepositoryID: "456789", WorkflowRef: "example-org/api/.github/workflows/build.yml@refs/heads/main"}
	got, err := Policy(match, jobs)
	if err != nil {
		t.Fatal(err)
	}
	want := `# ci-guard suggests this from 2 runs, 2026-12-01 to 2026-12-04.
# Started by: push (1), schedule (1).
# Check every line. If a step was malicious in one of these runs, what it used is
# here too.
version: 1
match:
  repository_id: "456789"
  workflow_ref: "example-org/api/.github/workflows/build.yml@refs/heads/main"
mode: monitor
dns:
  - proxy.golang.org # only in 1 of 2 runs; go
  - registry.npmjs.org # node, npm; in Run make�mode: enforce # x
https:
  - host: api.example.com # only in 1 of 2 runs; curl; in Run make�mode: enforce # x; sometimes blocked
    methods: [GET, POST]
    paths:
      - "/v1/a"
      - "/v1/token/*"
  - host: api.github.com # curl; in Run make�mode: enforce # x
    methods: [GET, POST]
    paths:
      - "/repos/example-org/other/issues"
      - "/repos/other/x"
      - "/user"

# Blocked in every run, so not listed above:
#   webhook.site: only in 1 of 2 runs; curl; in Run make�mode: enforce # x

# Not listed, because enforce mode closes everything but DNS and ports 80 and 443,
# and addresses without a name:
#   1.1.1.6:443: only in 1 of 2 runs; curl; in Run make�mode: enforce # x
#   db.example.net:5432: only in 1 of 2 runs; psql; in Run make�mode: enforce # x
#   quic.example.net:443/udp: only in 1 of 2 runs; curl; in Run make�mode: enforce # x

# Not listed, because these aren't full hostnames:
#   localname: only in 1 of 2 runs; curl; in Run make�mode: enforce # x

# Looked up, but not used. In enforce mode these names don't exist:
#   bad�mode: enforce�.example.org: only in 1 of 2 runs; dig; in Run make�mode: enforce # x
#   only.example.org: only in 1 of 2 runs; dig; in Run make�mode: enforce # x

# GitHub's own storage. Every policy allows it:
#   productionresultssa4.blob.core.windows.net: only in 1 of 2 runs; node; in Run make�mode: enforce # x
`
	if got != want {
		t.Errorf("got:\n%s", got)
	}
	// The policy allows what the jobs did, except what it lists as left out.
	p, _ := policy.Parse([]byte(got), policy.Central)
	e := policy.Resolve(p).WithRepository("example-org/api")
	for _, q := range [][3]string{{"api.github.com", "POST", "/repos/example-org/other/issues"}, {"registry.npmjs.org", "PUT", "/x"}, {"api.example.com", "POST", "/v1/token/z"}, {"github.com", "GET", "/actions/checkout"}} {
		if !e.AllowsRequest(q[0], q[1], q[2]) {
			t.Errorf("%q isn't allowed", q)
		}
	}
	if e.Mode != policy.ModeMonitor || e.AllowsHost("only.example.org") || e.AllowsHost("webhook.site") {
		t.Errorf("got %+v", e)
	}
}

func TestOwnPolicy(t *testing.T) {
	var events []monitor.Event
	for i := range 6 {
		events = append(events, connection("curl", "tcp", "1.1.1.1", 443, false, fmt.Sprintf("m%d.mirror.example.com", i)))
	}
	got, err := Policy(nil, []Job{{Run: "1", Events: events}})
	if err != nil || strings.Contains(got, "match:") || !strings.Contains(got, "#   *.mirror.example.com for 6 names\n") {
		t.Errorf("%v, got:\n%s", err, got)
	}
	if got, err := Policy(nil, []Job{{Run: "1"}}); err != nil || !strings.Contains(got, "dns: []\n") {
		t.Errorf("nothing used: %v\n%s", err, got)
	}
}

func TestShorten(t *testing.T) {
	var many, flat []string
	for i := range 30 {
		many = append(many, fmt.Sprintf("/repos/o/r%d/issues/%d", i%3, i))
		flat = append(flat, fmt.Sprintf("/%d", i))
	}
	for _, c := range []struct{ in, want []string }{
		{nil, nil},
		{[]string{"/b", "/a", "/b"}, []string{"/a", "/b"}},
		{[]string{"/a/***", "/a/b", "/a?x"}, []string{"/*"}},
		{[]string{"*", "/a"}, []string{"/*"}},
		{append(many, "/user"), []string{"/repos/o/r0/issues/*", "/repos/o/r1/issues/*", "/repos/o/r2/issues/*", "/user"}},
		{flat, []string{"/*"}},
	} {
		if got := shorten(c.in); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}
