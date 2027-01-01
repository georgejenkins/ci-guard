package monitor

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

func flow(client, server string) Flow {
	return Flow{"udp", netip.MustParseAddrPort(client), netip.MustParseAddrPort(server)}
}

const stub = "127.0.0.53:53"

// lookup1 returns a lookup of an A record.
func lookup1(t float64, f Flow, name string, addrs ...string) Lookup {
	l := Lookup{Time: sec(t), Flow: f, Name: name, Type: "A", Result: "NOERROR"}
	for _, a := range addrs {
		l.Addrs = append(l.Addrs, netip.MustParseAddr(a))
	}
	return l
}

// lines describes a report's lookups.
func lines(r *Report) []string {
	var out []string
	for _, l := range r.Lookups {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s %v %s %s", l.Name, l.Source, l.Steps, program(l.Program), l.Container)))
	}
	return out
}

func expect(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestLookups(t *testing.T) {
	m := newJob(t)
	curl := Chain{proc(101, "/usr/bin/curl", 11), proc(100, "/usr/bin/bash", 10), worker}
	node := Chain{proc(201, "/usr/bin/node", 21), proc(200, "/usr/bin/bash", 20), worker}
	resolved := Chain{proc(70, "/usr/lib/systemd/systemd-resolved", -80), systemd}

	// The kernel's event can come before or after the query.
	a, b := flow("127.0.0.1:4001", stub), flow("127.0.0.1:4002", stub)
	m.DNSSend(sec(11), curl, a)
	m.Lookup(lookup1(11.01, a, "one.example", "192.0.2.1"))
	aaaa := lookup1(11.02, a, "one.example")
	aaaa.Type = "AAAA"
	m.Lookup(aaaa)
	m.Lookup(lookup1(21.01, b, "two.example", "192.0.2.2", "192.0.2.3"))
	m.DNSSend(sec(21), node, b)
	// The VM's resolver asks its own server the same thing.
	up := flow("10.0.0.4:5001", "168.63.129.16:53")
	m.DNSSend(sec(11.02), resolved, up)
	m.Lookup(lookup1(11.03, up, "one.example", "192.0.2.1"))
	m.Lookup(lookup1(11.03, up, "other.example"))
	// The same port is used again later, by another process.
	m.DNSSend(sec(31), Chain{proc(301, "/usr/bin/wget", 31), proc(300, "/usr/bin/bash", 30), worker}, a)
	m.Lookup(lookup1(31.01, a, "three.example"))
	// Nor is an old event about the same port used for a later query.
	m.Lookup(lookup1(39, b, "unseen.example"))
	// Nobody was seen sending this one.
	m.Lookup(lookup1(32, flow("127.0.0.1:4009", stub), "nobody.example"))

	tcp := func(chain Chain, dest string) {
		m.Connect(sec(12), chain, Flow{Protocol: "tcp", Server: netip.MustParseAddrPort(dest)})
	}
	tcp(curl, "192.0.2.1:443")
	tcp(node, "192.0.2.3:443")
	tcp(node, "192.0.2.1:443") // another step looked this one up
	tcp(Chain{proc(202, "/usr/bin/git", 22), proc(200, "/usr/bin/bash", 20), worker}, "192.0.2.2:443")

	r := m.Report(sec(40))
	expect(t, lines(r),
		"one.example step [1] curl",
		"other.example system [] systemd-resolved",
		"two.example step [2] node",
		"three.example step [3] wget",
		"nobody.example system [] unknown",
		"unseen.example system [] unknown",
	)
	if l := r.Lookups[0]; !slices.Equal(l.Types, []string{"A", "AAAA"}) || l.Count != 2 || !l.Found || l.Allowed != nil {
		t.Errorf("got %+v", l)
	}
	hosts := make(map[string][]string)
	for _, c := range r.Connections {
		hosts[program(c.Program)+" "+c.Address] = c.Hosts
	}
	for k, want := range map[string][]string{
		"curl 192.0.2.1": {"one.example"},
		"node 192.0.2.3": {"two.example"},
		"node 192.0.2.1": {},
		"git 192.0.2.2":  {"two.example"},
	} {
		if !slices.Equal(hosts[k], want) {
			t.Errorf("%s: hosts are %q, want %q", k, hosts[k], want)
		}
	}
	// A second report must say the same.
	first, _ := json.Marshal(r)
	if second, _ := json.Marshal(m.Report(sec(40))); string(first) != string(second) {
		t.Errorf("the second report differs:\n%s\n%s", first, second)
	}
}

// Containers on their own network ask Docker, which asks for them.
func TestLookupsThroughDocker(t *testing.T) {
	m := newJob(t)
	container := func(id string, pid int, start float64) Chain {
		return Chain{in(id, proc(pid, "/bin/wget", start)), shim}
	}
	ask := func(at float64, chain Chain) {
		m.DNSSend(sec(at), chain, flow("127.0.0.1:4001", "127.0.0.11:53"))
	}
	forward := func(at float64, client, name string) {
		f := flow(client, "168.63.129.16:53")
		m.DNSSend(sec(at), Chain{dockerd, systemd}, f)
		m.Lookup(lookup1(at+0.01, f, name))
	}
	ask(12, container(webID, 500, 1))
	ask(12, container(appID, 600, 12))
	forward(12.01, "172.18.0.2:7001", "web.example")
	forward(12.02, "172.18.0.3:7002", "app.example")
	forward(12.03, "172.18.0.9:7003", "unclear.example")
	// Docker can report an address after the lookup.
	m.AddContainer(Container{ID: webID, Name: "web", Created: sec(1), Started: sec(1), Addrs: []netip.Addr{netip.MustParseAddr("172.18.0.2")}})
	m.AddContainer(Container{ID: appID, Name: "app", Created: sec(12), Started: sec(12), Addrs: []netip.Addr{netip.MustParseAddr("172.18.0.3")}})
	// With only one container asking, no address is needed.
	ask(33, container(appID, 601, 33))
	forward(33.01, "127.0.0.1:7004", "only.example")
	// The daemon's own lookups, such as for an image pull.
	forward(39.5, "127.0.0.1:7005", "registry.example")
	ask(39.9, container(appID, 602, 39.9))
	// The kernel's event about the container can come last.
	forward(45.01, "172.18.0.2:7006", "late.example")
	ask(45, container(webID, 501, 45))

	// Two containers ask one after the other, and Docker from its own address.
	ask(47, container(appID, 603, 47))
	forward(47.01, "127.0.0.1:7007", "first.example")
	ask(47.5, container(webID, 502, 47.5))
	forward(47.51, "127.0.0.1:7008", "second.example")
	// These two ask at the same time.
	ask(49, container(appID, 604, 49))
	ask(49.02, container(webID, 503, 49))
	forward(49.03, "127.0.0.1:7009", "either.example")

	expect(t, lines(m.Report(sec(50))),
		"web.example container [0] wget web",
		"app.example container [1] wget app",
		"unclear.example docker [1] dockerd",
		"only.example container [3] wget app",
		"registry.example docker [3] dockerd",
		"late.example container [3] wget web",
		"first.example container [3] wget app",
		"second.example container [3] wget web",
		"either.example docker [3] dockerd",
	)
}

// On some hosted runners, api.github.com is a proxy on the VM.
func TestInside(t *testing.T) {
	m := newJob(t)
	curl := Chain{proc(101, "/usr/bin/curl", 11), proc(100, "/usr/bin/bash", 10), worker}
	look := func(i int, chain Chain, name string, addrs ...string) {
		f := flow(fmt.Sprintf("127.0.0.1:%d", 4001+i), stub)
		m.DNSSend(sec(11), chain, f)
		m.Lookup(lookup1(11, f, name, addrs...))
	}
	look(0, curl, "one.example", "192.0.2.1")
	look(1, curl, "localhost", "127.0.0.1")
	look(2, curl, "app.localhost", "127.0.0.1")
	look(3, curl, "both.example", "127.0.0.1", "192.0.2.2")
	look(4, curl, "missing.example")
	look(5, Chain{worker, systemd}, "runner.example", "127.0.0.2")
	const line = "are left out too"
	if md := m.Report(sec(40)).Markdown(); strings.Contains(md, line) {
		t.Errorf("got %s", md)
	}
	look(6, curl, "api.github.com", "127.0.0.2")
	r := m.Report(sec(40))
	if md := r.Markdown(); !strings.Contains(md, "- Connections to <code>api&#46;github&#46;com</code> "+line) {
		t.Errorf("got %s", md)
	}
	for _, l := range r.Lookups {
		if want := l.Name == "api.github.com" || l.Name == "runner.example"; l.Inside != want {
			t.Errorf("%s: inside is %v", l.Name, l.Inside)
		}
	}
}

func TestLookupLimits(t *testing.T) {
	m := newJob(t)
	chain := Chain{proc(100, "/usr/bin/bash", 10), worker}
	for i := range maxSends + 10 {
		m.DNSSend(sec(10), chain, Flow{"udp", netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 1), netip.MustParseAddrPort(stub)})
	}
	if len(m.flows.sends) > maxSends {
		t.Errorf("%d sends are kept", len(m.flows.sends))
	}
	// Old ones make room for new ones.
	f := flow("127.0.0.1:9", stub)
	m.DNSSend(sec(200), chain, f)
	m.Lookup(lookup1(200, f, "late.example"))
	r := m.Report(sec(201))
	expect(t, lines(r), "late.example step [1] bash")
	if len(m.flows.sends) != 1 || len(m.flows.pending) != 0 {
		t.Errorf("%d sends and %d queries are left", len(m.flows.sends), len(m.flows.pending))
	}
}

func TestPolicyInReport(t *testing.T) {
	m := newJob(t)
	curl := Chain{proc(101, "/usr/bin/curl", 11), proc(100, "/usr/bin/bash", 10), worker}
	for i, name := range []string{"registry.npmjs.org", "evil.example", "a|b<img>.example", "github.com"} {
		f := flow(fmt.Sprintf("127.0.0.1:%d", 4001+i), stub)
		m.DNSSend(sec(11), curl, f)
		m.Lookup(lookup1(11, f, name, fmt.Sprintf("192.0.2.%d", i+1)))
	}
	f := flow("10.0.0.4:4001", stub)
	m.DNSSend(sec(11), Chain{worker, systemd}, f)
	m.Lookup(lookup1(11, f, "runner.example"))
	m.Connect(sec(11), curl, Flow{Protocol: "tcp", Server: netip.MustParseAddrPort("192.0.2.1:443")})
	e := policy.StrictDefault()
	e.DNS = []string{"registry.npmjs.org"}
	e = e.WithRepository("example-org/api")
	m.SetPolicy(ReportPolicy{Name: "build.yml", Version: strings.Repeat("ab", 20), Mode: policy.ModeMonitor}, &e)

	r := m.Report(sec(40))
	allowed := make(map[string]string)
	for _, l := range r.Lookups {
		allowed[l.Name] = "null"
		if l.Allowed != nil {
			allowed[l.Name] = fmt.Sprint(*l.Allowed)
		}
	}
	for name, want := range map[string]string{"registry.npmjs.org": "true", "github.com": "true", "evil.example": "false", "runner.example": "null"} {
		if allowed[name] != want {
			t.Errorf("%s: allowed is %s, want %s", name, allowed[name], want)
		}
	}
	md := r.Markdown()
	for _, want := range []string{
		"Policy: <code>build&#46;yml</code> at version <code>abababababab</code>, monitor mode.",
		"<code>registry&#46;npmjs&#46;org</code> <code>192&#46;0&#46;2&#46;1&#58;443</code>",
		"### Names outside the policy",
		"### Names looked up without a connection",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the summary has no %q:\n%s", want, md)
		}
	}
	_, rest, _ := strings.Cut(md, "### Names outside the policy")
	outside, without, _ := strings.Cut(rest, "### Names looked up without a connection")
	if !strings.Contains(outside, "evil&#46;example") || strings.Contains(outside, "github") || strings.Contains(outside, "runner&#46;example") {
		t.Errorf("names outside the policy: %s", outside)
	}
	if strings.Contains(without, "npmjs") || !strings.Contains(without, "github&#46;com") {
		t.Errorf("names without a connection: %s", without)
	}
	if strings.Contains(md, "<img") || strings.Contains(md, "a|b") {
		t.Error("a name was not escaped")
	}

	m = newJob(t)
	m.SetPolicy(ReportPolicy{Mode: policy.ModeEnforce, Reason: "No central policy matches this job."}, &e)
	if md := m.Report(time.Now()).Markdown(); !strings.Contains(md, "Policy: the strict default, enforce mode. No central policy matches this job") {
		t.Errorf("got %s", md)
	}
	m.SetPolicy(ReportPolicy{Name: policy.LocalFile, Version: strings.Repeat("ab", 20), Mode: policy.ModeEnforce, Entry: "ci.yml/go"}, &e)
	if md := m.Report(time.Now()).Markdown(); !strings.Contains(md, " with its entry "+code("ci.yml/go")+", enforce mode.") {
		t.Errorf("got %s", md)
	}
}
