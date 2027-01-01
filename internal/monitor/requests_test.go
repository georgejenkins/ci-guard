package monitor

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

func web(client, server string) Flow {
	return Flow{"tcp", netip.MustParseAddrPort(client), netip.MustParseAddrPort(server)}
}

func TestBlockedInReport(t *testing.T) {
	m := newJob(t)
	curl := Chain{proc(101, "/usr/bin/curl", 11), proc(100, "/usr/bin/bash", 10), worker}
	node := Chain{proc(201, "/usr/bin/node", 21), proc(200, "/usr/bin/bash", 20), worker}
	e := policy.StrictDefault().WithRepository("example-org/api")
	m.SetPolicy(ReportPolicy{
		Name: "build.yml", Mode: policy.ModeEnforce, Local: strings.Repeat("cd", 20), NotApplied: []string{"dns: evil.example"},
		Advisory: "This policy allows sudo.",
	}, &e)

	// A lookup of a name that isn't listed.
	f := flow("127.0.0.1:4001", stub)
	m.DNSSend(sec(11), curl, f)
	l := lookup1(11, f, "evil.example")
	l.Result, l.Blocked = "NXDOMAIN", true
	m.Lookup(l)

	// Requests on one connection. The last comes long after it was opened, and
	// the kernel's event about it comes late.
	f = web("10.0.0.4:5001", "192.0.2.1:443")
	request := func(at float64, method, path, reason string) {
		m.Request(Request{Time: sec(at), Opened: sec(21), Flow: f, Host: "api.github.com", Method: method, Path: path, Blocked: reason != "", Reason: reason})
	}
	request(21.1, "GET", "/repos/example-org/api", "")
	m.Connect(sec(21), node, f)
	request(22, "POST", "/gists", "the policy doesn't allow this method and path")
	request(400, "POST", "/gists", "the policy doesn't allow this method and path")

	// A connection to a bare address, and one whose name isn't what the
	// program looked up.
	f = web("10.0.0.4:5002", "192.0.2.66:443")
	m.Connect(sec(22), node, f)
	m.Request(Request{Time: sec(22), Opened: sec(22), Flow: f, Blocked: true, Reason: "it doesn't name a host"})
	f = web("10.0.0.4:5003", "192.0.2.7:443")
	m.Connect(sec(23), node, f)
	m.Request(Request{Time: sec(23), Opened: sec(23), Flow: f, Host: "codeload.github.com"})
	m.Request(Request{Time: sec(23), Opened: sec(23), Flow: f, Host: "codeload.github.com", Reason: "the server didn't answer"})

	// Packets that the firewall refused. Tetragon doesn't show the last one.
	f = web("10.0.0.4:5004", "192.0.2.66:22")
	m.Connect(sec(24), node, f)
	m.Refuse(Refused{sec(24), "tcp", f.Server})
	m.Refuse(Refused{sec(31), "protocol 253", netip.MustParseAddrPort("192.0.2.67:0")})

	// Connections that Tetragon stopped. They never reach the firewall.
	m.Deny(sec(25), node, "tcp", netip.MustParseAddrPort("192.0.2.68:22"))
	m.Deny(sec(26), node, "tcp", netip.MustParseAddrPort("192.0.2.68:22"))

	r := m.Report(sec(401))
	var got []string
	for _, q := range r.Requests {
		got = append(got, fmt.Sprint(program(q.Program), " ", q.Steps, " ", q.Host, " ", q.Method, " ", q.Path, " ", q.Blocked, " ", q.Count))
	}
	expect(t, got,
		"node [2] api.github.com GET /repos/example-org/api false 1",
		"node [2] api.github.com POST /gists true 2",
		"node [2]    true 1",
		"node [2] codeload.github.com   false 1",
		"node [2] codeload.github.com   false 1",
	)
	got = nil
	for _, c := range r.Connections {
		got = append(got, fmt.Sprint(program(c.Program), " ", c.Steps, " ", c.Address, " ", c.Port, " ", c.Hosts, " ", c.Blocked))
	}
	expect(t, got,
		"node [2] 192.0.2.1 443 [api.github.com] false",
		"node [2] 192.0.2.66 443 [] true",
		"node [2] 192.0.2.7 443 [codeload.github.com] false",
		"node [2] 192.0.2.66 22 [] true",
		"node [2] 192.0.2.68 22 [] true",
		"unknown [3] 192.0.2.67 0 [] true",
	)

	md := r.Markdown()
	_, after, _ := strings.Cut(md, "### Blocked")
	blocked, after, _ := strings.Cut(after, "### Allowed, but failed")
	failed, reached, _ := strings.Cut(after, "### Connections by step")
	for part, want := range map[string][]string{
		md: {
			"Enforce mode: ci-guard blocked 6 destinations. Steps reached 2 destinations",
			"narrowed by this repository's own policy at version <code>cdcdcdcdcdcd</code>",
			"> This policy allows sudo&#46;", "- <code>dns&#58; evil&#46;example</code>",
		},
		blocked: {
			"| Install | <code>curl</code> | <code>evil&#46;example</code> | The policy doesn't list this name. |",
			"<code>api&#46;github&#46;com</code> <code>POST &#47;gists</code> ×2 | The policy doesn&#39;t allow this method and path&#46; |",
			"<code>192&#46;0&#46;2&#46;66&#58;443</code> | It doesn&#39;t name a host&#46; |",
			"<code>192&#46;0&#46;2&#46;66&#58;22</code> | Only DNS and ports 80 and 443 are open. |",
			"<code>192&#46;0&#46;2&#46;68&#58;22</code> ×2 | Only DNS and ports 80 and 443 are open. |",
			"| Deploy (likely) | <code>unknown</code> | <code>192&#46;0&#46;2&#46;67</code> PROTOCOL 253 |",
		},
		failed:  {"<code>codeload&#46;github&#46;com</code> | The server didn&#39;t answer&#46; |"},
		reached: {"api&#46;github&#46;com", "codeload&#46;github&#46;com"},
	} {
		for _, w := range want {
			if !strings.Contains(part, w) {
				t.Errorf("no %q in:\n%s", w, part)
			}
		}
	}
	if strings.Contains(reached, "192&#46;0&#46;2&#46;66") || strings.Contains(md, "Names outside the policy") {
		t.Errorf("blocked traffic is listed as if it wasn't:\n%s", md)
	}
	first, _ := json.Marshal(r)
	if second, _ := json.Marshal(m.Report(sec(401))); string(first) != string(second) {
		t.Errorf("the second report differs:\n%s\n%s", first, second)
	}
}

func TestWouldBeBlocked(t *testing.T) {
	m := newJob(t)
	curl := Chain{proc(101, "/usr/bin/curl", 11), proc(100, "/usr/bin/bash", 10), worker}
	for _, dest := range []string{"192.0.2.1:443", "192.0.2.2:22", "192.0.2.3:443", "10.0.0.9:5432", "192.0.2.4:53"} {
		m.Connect(sec(11), curl, web("10.0.0.4:1", dest))
	}
	f := flow("127.0.0.1:4001", stub)
	m.DNSSend(sec(11), curl, f)
	m.Lookup(lookup1(11, f, "registry.npmjs.org", "192.0.2.1"))
	e := policy.StrictDefault()
	m.SetPolicy(ReportPolicy{Name: "build.yml", Mode: policy.ModeMonitor}, &e)
	_, after, _ := strings.Cut(m.Report(sec(40)).Markdown(), "### Connections that enforce mode would block")
	would, _, _ := strings.Cut(after, "### Connections by step")
	for address, want := range map[string]bool{"2&#46;1&#58;443": false, "2&#46;2&#58;22": true, "2&#46;3&#58;443": true, "5432": false, "2&#46;4&#58;53": false} {
		if strings.Contains(would, address) != want {
			t.Errorf("%s: want %v in %s", address, want, would)
		}
	}
}

// In monitor mode, a policy can ask to read encrypted requests.
func TestReadInReport(t *testing.T) {
	m := newJob(t)
	curl := Chain{proc(101, "/usr/bin/curl", 11), proc(100, "/usr/bin/bash", 10), worker}
	java := Chain{proc(201, "/usr/bin/java", 21), proc(200, "/usr/bin/bash", 20), worker}
	e := policy.StrictDefault().WithRepository("example-org/api")
	e.Mode, e.TLSVisibility = policy.ModeMonitor, policy.VisibilityAll
	m.SetPolicy(ReportPolicy{Name: "build.yml", Mode: policy.ModeMonitor}, &e)
	at := 11.0
	request := func(chain Chain, client, host, method, path, unread string) {
		at += 0.1
		f := web(client, "192.0.2.1:443")
		if chain[0].PID == 201 {
			at = max(at, 21)
		}
		m.Connect(sec(at), chain, f)
		m.Request(Request{Time: sec(at), Opened: sec(at), Flow: f, Host: host, Method: method, Path: path, Unread: unread})
	}
	for _, p := range []string{"/a", "/b", "/c", "/d", "/a"} {
		request(curl, "10.0.0.4:5001", "registry.npmjs.org", "GET", p, "")
	}
	request(curl, "10.0.0.4:5002", "api.github.com", "POST", "/gists", "")
	request(curl, "10.0.0.4:5003", "api.github.com", "GET", "/meta", "")
	request(java, "10.0.0.4:5004", "repo.maven.apache.org", "", "", "this Java program has its own list of certificates")
	request(java, "10.0.0.4:5005", "", "", "", "the program doesn't name a host")
	md := m.Report(sec(40)).Markdown()
	for _, want := range []string{
		"### Requests that enforce mode would block\n\n| Step | Program | Request | Reason |\n| --- | --- | --- | --- |\n" +
			"| Install | <code>curl</code> | <code>api&#46;github&#46;com</code> <code>POST &#47;gists</code> | The policy doesn't allow this method and path. |\n\n",
		"### Requests by step\n\nThose that can send data come first.\n\n| Step | Program | Host | Request |\n| --- | --- | --- | --- |\n" +
			"| Install | <code>curl</code> | <code>api&#46;github&#46;com</code> | <code>POST</code> <code>&#47;gists</code> |\n" +
			"| Install | <code>curl</code> | <code>registry&#46;npmjs&#46;org</code> | <code>GET</code> <code>&#47;a</code>, <code>&#47;b</code>, <code>&#47;c</code>, and 1 more ×5 |\n" +
			"| Install | <code>curl</code> | <code>api&#46;github&#46;com</code> | <code>GET</code> <code>&#47;meta</code> |\n\n",
		"Connections that stayed encrypted (2)</summary>",
		"| Test | <code>java</code> | <code>repo&#46;maven&#46;apache&#46;org</code> | This Java program has its own list of certificates&#46; |\n",
		"| Test | <code>java</code> | <code>unknown</code> | The program doesn&#39;t name a host&#46; |\n",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("no %q in:\n%s", want, md)
		}
	}
	e.TLSVisibility = policy.VisibilityOff
	if md := m.Report(sec(40)).Markdown(); strings.Contains(md, "Requests by step") {
		t.Error("requests are listed although the policy doesn't ask for them")
	}
}
