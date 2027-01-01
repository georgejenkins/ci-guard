package tetragon

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/georgejenkins/ci-guard/internal/fetch"
	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/runnerlog"
)

const (
	agentPID   = 10
	workerPID  = 50
	gatewayPID = 60
)

func process(pid uint32, binary, args string) *tetragon.Process {
	return &tetragon.Process{ExecId: fmt.Sprint(pid), Pid: wrapperspb.UInt32(pid), Binary: binary, Arguments: args, StartTime: timestamppb.Now()}
}

func event(function string, p *tetragon.Process, args ...*tetragon.KprobeArgument) *tetragon.GetEventsResponse {
	return &tetragon.GetEventsResponse{Time: timestamppb.Now(), Event: &tetragon.GetEventsResponse_ProcessKprobe{ProcessKprobe: &tetragon.ProcessKprobe{
		FunctionName: function, Process: p, Parent: process(workerPID, "/r/bin/Runner.Worker", ""), Args: args,
	}}}
}

func sock(addr string, port uint32) *tetragon.KprobeArgument {
	return &tetragon.KprobeArgument{Arg: &tetragon.KprobeArgument_SockArg{SockArg: &tetragon.KprobeSock{Daddr: addr, Dport: port, Protocol: "IPPROTO_TCP"}}}
}

func skb(proto, addr string, port uint32) *tetragon.KprobeArgument {
	return &tetragon.KprobeArgument{Arg: &tetragon.KprobeArgument_SkbArg{SkbArg: &tetragon.KprobeSkb{Daddr: addr, Dport: port, Protocol: proto}}}
}

func num(n int32) *tetragon.KprobeArgument {
	return &tetragon.KprobeArgument{Arg: &tetragon.KprobeArgument_IntArg{IntArg: n}}
}

func file(path string) *tetragon.KprobeArgument {
	return &tetragon.KprobeArgument{Arg: &tetragon.KprobeArgument_FileArg{FileArg: &tetragon.KprobeFile{Path: path}}}
}

// handle returns what the events add to the report, as short lines.
func started(path string) *tetragon.KprobeArgument {
	return &tetragon.KprobeArgument{Arg: &tetragon.KprobeArgument_LinuxBinprmArg{LinuxBinprmArg: &tetragon.KprobeLinuxBinprm{Path: path}}}
}

func handle(events ...*tetragon.GetEventsResponse) (lines []string, canaries int) {
	m := monitor.New(runnerlog.New(), time.Now(), nil)
	h := &Handler{Monitor: m, Self: []int{agentPID}, Runner: []int{workerPID}, Canary: func() { canaries++ }}
	h.Protect(&Protection{Guard: []int{agentPID, gatewayPID}, Secrets: true})
	for _, e := range events {
		h.Handle(e)
	}
	r := m.Report(time.Now())
	for _, c := range r.Connections {
		line := fmt.Sprintf("%s %s %d %s", c.Protocol, c.Address, c.Port, c.Args)
		if c.Blocked {
			line += "blocked"
		}
		lines = append(lines, line)
	}
	for _, a := range r.Alerts {
		line := strings.TrimSpace(a.Name + " " + a.Detail)
		if a.Blocked {
			line += " blocked"
		}
		lines = append(lines, line)
	}
	return lines, canaries
}

func TestHandle(t *testing.T) {
	curl := process(100, "/usr/bin/curl", "-u me:hunter2 https://example.com/?k=hunter2")
	inContainer := process(101, "/x", "")
	inContainer.Docker = "0123456789012345678901234567890"
	override := func(ev *tetragon.GetEventsResponse, policy string) *tetragon.GetEventsResponse {
		ev.GetProcessKprobe().Action, ev.GetProcessKprobe().PolicyName = tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE, policy
		return ev
	}
	sockaddr := func(addr string, port uint32) *tetragon.KprobeArgument {
		return &tetragon.KprobeArgument{Arg: &tetragon.KprobeArgument_SockaddrArg{SockaddrArg: &tetragon.KprobeSockaddr{Addr: addr, Port: port}}}
	}
	named := func(binary string) *tetragon.Process {
		p := process(100, binary, "")
		p.Docker = inContainer.Docker
		return p
	}
	inside := func(ev *tetragon.GetEventsResponse, pid int32) *tetragon.GetEventsResponse {
		ev.GetProcessKprobe().Data = []*tetragon.KprobeArgument{num(pid), num(0)}
		return ev
	}
	tests := []struct {
		name string
		ev   *tetragon.GetEventsResponse
		want []string
	}{
		{"tcp, with arguments redacted", event("tcp_connect", curl, sock("198.51.100.1", 443)), []string{"tcp 198.51.100.1 443 -u *** https://example.com/?***"}},
		{"ipv6", event("tcp_connect", inContainer, sock("2001:db8::1", 443)), []string{"tcp 2001:db8::1 443 "}},
		{"ipv4 in ipv6", event("tcp_connect", inContainer, sock("::ffff:198.51.100.1", 443)), []string{"tcp 198.51.100.1 443 "}},
		{"loopback in ipv6", event("tcp_connect", inContainer, sock("::ffff:127.0.0.1", 443)), nil},
		{"udp", event("ip_send_skb", inContainer, skb("IPPROTO_UDP", "198.51.100.1", 53)), []string{"udp 198.51.100.1 53 "}},
		{"udp route lookup", event("ip_send_skb", inContainer, skb("IPPROTO_UDP", "198.51.100.1", 0)), nil},
		{"icmp has no port", event("ip_send_skb", inContainer, skb("IPPROTO_ICMP", "198.51.100.1", 2048)), []string{"icmp 198.51.100.1 0 "}},
		{"bad address", event("tcp_connect", inContainer, sock("", 443)), nil},
		{"missing argument", event("tcp_connect", inContainer), nil},
		{"raw socket", event("security_socket_create", inContainer, num(2), num(3), num(1)), []string{"raw-socket raw IP socket"}},
		{"packet socket", event("security_socket_create", inContainer, num(17), num(2), num(0)), []string{"raw-socket packet socket"}},
		{"runner memory", event("security_ptrace_access_check", inContainer, num(workerPID), num(18)), []string{"runner-memory-access process 50"}},
		{"runner memory, blocked", override(event("security_ptrace_access_check", inContainer, num(workerPID), num(18)), secretsPolicy), []string{"runner-memory-access process 50 blocked"}},
		{"the gateway's memory", event("security_ptrace_access_check", inContainer, num(gatewayPID), num(18)), []string{"tampering tried to access the memory of ci-guard"}},
		{"signal", override(event("security_task_kill", inContainer, num(agentPID), num(9)), secretsPolicy), []string{"tampering sent signal 9 to ci-guard blocked"}},
		{"connection, blocked", override(event("security_socket_connect", inContainer, sock("", 0), sockaddr("::ffff:198.51.100.1", 22)), egressPolicy), []string{"tcp 198.51.100.1 22 blocked"}},
		{"other memory", event("security_ptrace_access_check", inContainer, num(77), num(18)), []string{"process-memory-access process 77"}},
		{"own memory", event("security_ptrace_access_check", inContainer, num(101), num(18)), nil},
		{"ebpf", event("security_bpf", inContainer, num(5)), []string{"ebpf-load"}},
		{"module file", event("security_kernel_read_file", inContainer, file("/tmp/x.ko"), num(2)), []string{"kernel-module-load /tmp/x.ko"}},
		{"module data", event("security_kernel_load_data", inContainer, num(2)), []string{"kernel-module-load"}},
		{"credentials", event("security_file_open", inContainer, file("/root/.ssh/id_rsa"), num(1)), []string{"credential-access /root/.ssh/id_rsa"}},
		{"credentials, only written", event("security_file_open", inContainer, file("/root/.ssh/id_rsa"), num(2)), nil},
		{"the runner's own credentials", event("security_file_open", inContainer, file("/r/.credentials"), num(2)), []string{"credential-access /r/.credentials"}},
		{"npm's token, by npm", event("security_file_open", named("/opt/node/bin/node"), file("/home/runner/.npmrc"), num(1)), nil},
		{"npm's token, by something else", event("security_file_open", named("/usr/bin/curl"), file("/home/runner/.npmrc"), num(1)), []string{"credential-access /home/runner/.npmrc"}},
		{"a cloud's credentials, by its own tool", event("security_file_open", named("/usr/bin/../../opt/az/bin/python3"), file("/home/runner/.azure/msal_token_cache.json"), num(1)), nil},
		{"a cloud's credentials", event("security_file_open", named("/usr/bin/python3"), file("/home/runner/.azure/msal_token_cache.json"), num(1)), []string{"credential-access /home/runner/.azure/msal_token_cache.json"}},
		{"a cluster's credentials", event("security_file_open", named("/usr/local/bin/kubectl"), file("/home/runner/.kube/config"), num(1)), nil},
		{"the token that checkout keeps, by git", event("security_file_open", named("/usr/lib/git-core/git-remote-https"), file("/w/_temp/git-credentials-1.config"), num(1)), nil},
		{"the token that checkout keeps", event("security_file_open", named("/usr/bin/cat"), file("/w/_temp/git-credentials-1.config"), num(1)), []string{"credential-access /w/_temp/git-credentials-1.config"}},
		{"its own environment", event("security_file_open", named("/usr/bin/curl"), file("/proc/100/environ"), num(1)), nil},
		{"its own environment, in a container", inside(event("security_file_open", inContainer, file("/proc/7/environ"), num(1)), 7), nil},
		{"another process's environment", inside(event("security_file_open", inContainer, file("/proc/8/environ"), num(1)), 7), []string{"process-environment-access"}},
		{"a thread's environment", event("security_file_open", named("/usr/bin/curl"), file("/proc/99/task/98/environ"), num(1)), []string{"process-environment-access"}},
		{"the runner looks at all of them", event("security_file_open", process(workerPID, "/r/bin/Runner.Worker", ""), file("/proc/99/environ"), num(1)), nil},
		{"a file with that name", event("security_file_open", curl, file("/src/environ"), num(1)), nil},
		{"the agent itself", event("tcp_connect", process(agentPID, "/a", ""), sock("198.51.100.1", 443)), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, canaries := handle(tt.ev)
			if !slices.Equal(got, tt.want) || canaries != 0 {
				t.Errorf("got %q (%d canaries), want %q", got, canaries, tt.want)
			}
		})
	}
}

func TestConfiguredCredentials(t *testing.T) {
	p := protection()
	p.Credentials = policy.CredentialFiles(&policy.Effective{Credentials: []policy.Credential{
		{File: "~/.config/acme/token", Programs: []string{"acme"}}, {File: "/etc/a \"b\"", Programs: nil}, {File: "~/.npmrc", Programs: []string{"cat"}},
		{File: "*/.credentials", Programs: []string{"*"}},
	}})
	list, err := p.policies()
	if err != nil {
		t.Fatal(err)
	}
	var values []string
	for _, k := range parse(t, list[0]).Spec.Kprobes {
		for _, s := range k.Selectors {
			for _, a := range s.MatchArgs {
				if a.Operator == "Postfix" && slices.Contains(a.Values, environment) {
					values = a.Values
				}
			}
		}
	}
	for _, want := range []string{"/.config/acme/token", "/etc/a \"b\"", "/.npmrc"} {
		if n := len(slices.DeleteFunc(slices.Clone(values), func(v string) bool { return v != want })); n != 1 {
			t.Errorf("Tetragon compares %q %d times: %q", want, n, values)
		}
	}
	for _, tt := range []struct {
		file, program string
		alert         bool
	}{
		{"/home/runner/.config/acme/token", "/usr/bin/acme", false},
		{"/home/runner/.config/acme/token", "/usr/bin/cat", true},
		{"/srv/.config/acme/token", "/usr/bin/cat", false}, // in no home folder
		{"/home/runner/.npmrc", "/usr/bin/cat", false},
		{"/src/.npmrc", "/usr/bin/cat", true},
		{"/etc/a \"b\"", "/usr/bin/cat", true},
		{"/src/.credentials", "/usr/bin/cat", false},
		{p.RunnerRoot + "/.credentials", "/usr/bin/cat", true}, // whatever the policy says
	} {
		m := monitor.New(runnerlog.New(), time.Now(), nil)
		h := &Handler{Monitor: m, Self: []int{agentPID}}
		h.Protect(p)
		from := process(100, tt.program, "")
		from.Docker = "0123456789012345678901234567890"
		h.Handle(event("security_file_open", from, file(tt.file), num(fileRead)))
		got := m.Report(time.Now()).Alerts
		if (len(got) == 1) != tt.alert {
			t.Errorf("%s by %s: got %+v", tt.file, tt.program, got)
		}
	}
}

func TestCanary(t *testing.T) {
	self := process(agentPID, "/a", "")
	if _, n := handle(event("security_socket_create", self, num(2), num(3), num(CanaryProtocol))); n != 1 {
		t.Error("the agent's test event was missed")
	}
	// Another process must not be able to fake it.
	if _, n := handle(event("security_socket_create", process(100, "/x", ""), num(2), num(3), num(CanaryProtocol))); n != 0 {
		t.Error("another process's event was taken for the test event")
	}
}

func TestDetachedProcessKeepsItsStep(t *testing.T) {
	log := runnerlog.New()
	now := time.Now().UTC().Truncate(time.Second)
	for _, l := range []string{"StepsRunner] Processing step: DisplayName='Build'", "ProcessInvokerWrapper] Process started with process id 100, waiting for process exit."} {
		log.Line(fmt.Sprintf("[%s INFO %s", now.Format("2006-01-02 15:04:05Z"), l), time.Time{})
	}
	m := monitor.New(log, now, []int{workerPID})
	h := &Handler{Monitor: m, Runner: []int{workerPID}}
	h.Handle(event("security_bprm_check", process(100, "/usr/bin/bash", ""), started("/usr/bin/curl"), num(1001), num(1001), num(1)))
	connect := event("tcp_connect", process(100, "/usr/bin/curl", ""), sock("198.51.100.1", 443))
	connect.GetProcessKprobe().Parent = process(1, "/usr/lib/systemd/systemd", "")
	h.Handle(connect)
	r := m.Report(time.Now())
	if len(r.Connections) != 1 || r.Connections[0].Source != monitor.SourceStep || len(r.Alerts) != 0 {
		t.Errorf("got %+v, alerts %+v", r.Connections, r.Alerts)
	}
}

func protection() *Protection {
	return &Protection{
		Runner: []string{"/home/runner/actions runner/bin/Runner.Worker", "/home/runner/actions runner/bin/Runner.Listener"}, RunnerRoot: "/home/runner/actions runner",
		RunnerPIDs: []int{40, workerPID}, Guard: []int{agentPID, 11, gatewayPID},
	}
}

// spec is what the tests read of a policy.
type spec struct {
	Metadata struct{ Name string }
	Spec     struct {
		Options []struct{ Name, Value string }
		Kprobes []struct {
			Call      string
			Args      []any
			Data      []any
			Selectors []struct {
				MatchPIDs []struct{ Values []int }
				MatchArgs []struct {
					Args     []int
					Operator string
					Values   []string
				}
				MatchActions  []struct{ Action string }
				MatchBinaries []struct{ FollowChildren bool }
			}
		}
	}
}

func parse(t *testing.T, p tracingPolicy) (doc spec) {
	t.Helper()
	// Tetragon goes through JSON too, which doesn't take a number for a string.
	var raw any
	if err := yaml.Unmarshal([]byte(p.yaml), &raw); err != nil {
		t.Fatalf("%s: %v", p.name, err)
	}
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("%s: %v", p.name, err)
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", p.name, err)
	}
	if doc.Metadata.Name != p.name || len(doc.Spec.Kprobes) == 0 {
		t.Errorf("%s: name is %q, %d hooks", p.name, doc.Metadata.Name, len(doc.Spec.Kprobes))
	}
	for line := range strings.Lines(p.yaml) {
		if strings.Contains(line, "{{") && !strings.HasPrefix(line, "#") {
			t.Errorf("%s: placeholder left in %s", p.name, line)
		}
	}
	return doc
}

// checkSharedLists makes sure that a policy means what it says. Tetragon v1.8.0
// loads all hooks of a policy together, unless the policy switches that off, and
// then the lists of one hook replace those at the same place in the others.
func checkSharedLists(t *testing.T, p tracingPolicy) {
	t.Helper()
	for _, o := range parse(t, p).Spec.Options {
		if o.Name == "disable-kprobe-multi" && o.Value == "1" {
			return
		}
	}
	var doc struct {
		Spec struct {
			Kprobes []struct {
				Call      string
				Selectors []struct {
					MatchArgs []struct {
						Operator string
						Values   []string
					} `yaml:"matchArgs"`
					MatchBinaries []struct {
						Operator       string
						Values         []string
						FollowChildren bool `yaml:"followChildren"`
					} `yaml:"matchBinaries"`
				}
			}
		}
	}
	if err := yaml.Unmarshal([]byte(p.yaml), &doc); err != nil {
		t.Fatal(err)
	}
	first := make(map[string]string)
	for _, k := range doc.Spec.Kprobes {
		number := make(map[string]int)
		same := func(kind string, values any) {
			place := fmt.Sprint(kind, " ", number[kind])
			number[kind]++
			if text := fmt.Sprint(values); first[place] == "" {
				first[place] = text
			} else if first[place] != text {
				t.Errorf("%s: %s has %s, but another hook has %s at the same place", p.name, k.Call, text, first[place])
			}
		}
		for _, s := range k.Selectors {
			for _, a := range s.MatchArgs {
				kind := strings.TrimPrefix(a.Operator, "Not")
				if _, err := strconv.ParseInt(a.Values[0], 0, 64); err == nil && (kind == "Equal" || kind == "Mask") {
					continue // these are part of the selector itself
				}
				same(kind, a.Values)
			}
			same("binaries", s.MatchBinaries)
		}
	}
}

func TestSharedLists(t *testing.T) {
	list, err := recording()
	if err != nil {
		t.Fatal(err)
	}
	checkout, err := read(checkoutPolicy, "source-checkout", tetragon.TracingPolicyMode_TP_MODE_MONITOR_ONLY, map[string]any{"FOLDER": "/w"})
	if err != nil {
		t.Fatal(err)
	}
	files, err := watchFiles(3, []string{"/w/a", "/w/b/c"}, []string{"/w/b"})
	if err != nil || len(files) != 1 || files[0].name != filesPolicy+"-3" || !strings.Contains(files[0].yaml, `values: ["/w/a", "/w/b/c", "/w/b"]`) {
		t.Fatalf("got %+v, %v", files, err)
	}
	list = append(list, checkout, files[0])
	for i := range 8 {
		p := protection()
		p.Files = &Files{Inodes: []uint64{7}, Devices: []uint32{1}, Secrets: map[uint64]string{9: "/r/.credentials"}}
		p.NoNamespaces, p.NoRareFeatures, p.Secrets, p.Hidden, p.Restrict = true, true, i&1 != 0, i&2 != 0, i&4 != 0
		more, err := p.policies()
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, more...)
	}
	for _, p := range list {
		checkSharedLists(t, p)
	}
}

func TestPolicies(t *testing.T) {
	list, err := recording()
	if err != nil || len(list) != 3 {
		t.Fatalf("got %d policies, %v", len(list), err)
	}
	for _, p := range list {
		for _, k := range parse(t, p).Spec.Kprobes {
			for _, s := range k.Selectors {
				for _, a := range s.MatchActions {
					if a.Action != "Post" {
						t.Errorf("%s: action %s would do more than observe", p.name, a.Action)
					}
				}
			}
		}
	}

	// Without a policy in enforce mode, nothing is blocked.
	p := protection()
	list, err = p.policies()
	if err != nil || len(list) != 1 || list[0].mode != tetragon.TracingPolicyMode_TP_MODE_MONITOR_ONLY {
		t.Fatalf("got %+v, %v", list, err)
	}
	doc := parse(t, list[0])
	if len(doc.Spec.Options) != 0 || len(doc.Spec.Kprobes) != 6 {
		t.Errorf("got %+v", doc.Spec)
	}
	for _, k := range doc.Spec.Kprobes {
		if len(k.Selectors) == 0 {
			t.Errorf("%s: everything would match", k.Call)
		}
		for _, s := range k.Selectors {
			if len(s.MatchActions) != 0 || len(s.MatchArgs) == 0 {
				t.Errorf("%s: got %+v", k.Call, s)
			}
		}
	}

	for _, k := range doc.Spec.Kprobes {
		if k.Call == "security_file_open" && (len(k.Selectors) > 5 || len(k.Args)+len(k.Data) > 5) {
			t.Errorf("Tetragon can't take so much for one hook: %+v", k)
		}
	}

	p.Secrets, p.Egress = true, true
	p.Addresses = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	list, err = p.policies()
	if err != nil || len(list) != 2 {
		t.Fatalf("got %d policies, %v", len(list), err)
	}
	for _, l := range list {
		if o := parse(t, l).Spec.Options[0]; o.Name != "policy-mode" || o.Value != "enforce" || l.mode != tetragon.TracingPolicyMode_TP_MODE_ENFORCE {
			t.Errorf("%s: got the option %+v", l.name, o)
		}
	}
	for _, k := range parse(t, list[0]).Spec.Kprobes {
		first, last := k.Selectors[0], k.Selectors[len(k.Selectors)-1]
		// Whatever isn't blocked still has to be reported.
		if len(first.MatchActions) != 1 || first.MatchActions[0].Action != "Override" || len(last.MatchActions) != 0 {
			t.Errorf("%s: got %+v", k.Call, k.Selectors)
		}
	}
	for _, want := range []string{
		`"/home/runner/actions runner/.credentials"`,
		`values: ["/home/runner/actions runner/bin/Runner.Worker", "/home/runner/actions runner/bin/Runner.Listener"]`,
		`values: ["40", "50", "10", "11", "60"]`,
	} {
		if !strings.Contains(list[0].yaml, want) {
			t.Errorf("no %s in:\n%s", want, list[0].yaml)
		}
	}
	egress := parse(t, list[1]).Spec.Kprobes[0].Selectors[1]
	if want := []string{"127.0.0.0/8", "::ffff:127.0.0.0/104", "::1/128"}; !slices.Equal(egress.MatchArgs[2].Values, want) || !slices.Equal(egress.MatchPIDs[0].Values, []int{agentPID}) {
		t.Errorf("got %+v", egress)
	}

	p.Secrets, p.Hidden = false, true
	list, err = p.policies()
	if err != nil || len(list) != 3 || list[1].name != programsPolicy || list[1].mode != tetragon.TracingPolicyMode_TP_MODE_ENFORCE {
		t.Fatalf("got %+v, %v", list, err)
	}
	selectors := func(p tracingPolicy) string {
		var out []string
		for _, s := range parse(t, p).Spec.Kprobes[0].Selectors {
			who := ""
			if len(s.MatchBinaries) == 1 && s.MatchBinaries[0].FollowChildren {
				who = "job "
			}
			for _, a := range s.MatchArgs {
				who += fmt.Sprint(a.Args[0], " ", a.Operator, " ", a.Values, " ")
			}
			out = append(out, who+s.MatchActions[0].Action)
		}
		return strings.Join(out, "; ")
	}
	// Programs with a name and a file pass. The job's others are stopped.
	if got := selectors(list[1]); got != "0 Prefix [/] 3 NotEqual [0] NoPost; job Override; Post" {
		t.Errorf("got %s", got)
	}
	allow := []string{"/usr/*", "/opt/a b", `/tmp/"x`}
	p.Programs, p.Restrict = &policy.Programs{Allow: &allow, Deny: []string{"/usr/bin/nc", "/usr/bin/nmap*"}}, true
	const rest = " 0 NotEqual [/usr/bin/nc] 0 NotPrefix [/usr/bin/nmap] 3 NotEqual [0] Post; "
	for _, want := range []string{
		`0 Equal [/opt/a b /tmp/"x]` + rest + "0 Prefix [/usr/]" + rest + "job Override; Post",
		"0 Prefix [/]" + rest + "job Override; Post",
	} {
		if list, err = p.policies(); err != nil || len(list) != 3 {
			t.Fatalf("got %d policies, %v", len(list), err)
		}
		if got := selectors(list[1]); got != want {
			t.Errorf("got %s\nwant %s", got, want)
		}
		p.Programs.Allow = nil // only the denied ones
	}
	p.Hidden, p.Restrict = false, false
	if list, err = p.policies(); err != nil || len(list) != 2 {
		t.Errorf("monitor mode needs no policy for programs: got %d, %v", len(list), err)
	}

	// Parts of the kernel.
	for _, tt := range []struct {
		namespaces, rare bool
		calls            string
	}{{true, false, "security_create_user_ns"}, {false, true, "sys_io_uring_setup security_socket_create"}, {true, true, "security_create_user_ns sys_io_uring_setup security_socket_create"}} {
		for _, block := range []bool{false, true} {
			p.NoNamespaces, p.NoRareFeatures, p.Restrict, p.Programs = tt.namespaces, tt.rare, block, nil
			if list, err = p.policies(); err != nil || len(list) != 3 || list[1].name != featuresPolicy {
				t.Fatalf("got %+v, %v", list, err)
			}
			mode, options, action := tetragon.TracingPolicyMode_TP_MODE_MONITOR_ONLY, 0, "Post"
			if block {
				mode, options, action = tetragon.TracingPolicyMode_TP_MODE_ENFORCE, 2, "Override"
			}
			doc := parse(t, list[1])
			var calls []string
			for _, k := range doc.Spec.Kprobes {
				calls = append(calls, k.Call)
				if s := k.Selectors; len(s) != 1 || len(s[0].MatchBinaries) != 1 || !s[0].MatchBinaries[0].FollowChildren || s[0].MatchActions[0].Action != action {
					t.Errorf("%s: got %+v", k.Call, s)
				}
			}
			if got := strings.Join(calls, " "); got != tt.calls || list[1].mode != mode || len(doc.Spec.Options) != options {
				t.Errorf("got %s in %+v", got, doc)
			}
		}
	}
	p.Secrets, p.NoNamespaces, p.NoRareFeatures, p.Restrict = true, false, false, false

	p.Files = &Files{Inodes: []uint64{7, 1 << 40}, Devices: []uint32{Device(8<<8 | 1)}}
	for _, block := range []bool{false, true} {
		p.Files.Block = block
		if list, err = p.policies(); err != nil || len(list) != 3 {
			t.Fatalf("got %d policies, %v", len(list), err)
		}
		mode, options, action := tetragon.TracingPolicyMode_TP_MODE_MONITOR_ONLY, 1, "Post"
		if block {
			mode, options, action = tetragon.TracingPolicyMode_TP_MODE_ENFORCE, 2, "Override"
		}
		doc := parse(t, list[1])
		if list[1].name != runnerPolicy || list[1].mode != mode || len(doc.Spec.Options) != options || len(doc.Spec.Kprobes) != 4 {
			t.Errorf("got %+v", doc)
		}
		for _, k := range doc.Spec.Kprobes {
			for _, s := range k.Selectors {
				if !slices.Equal(s.MatchPIDs[0].Values, p.RunnerPIDs) || len(s.MatchActions) != 1 || s.MatchActions[0].Action != action ||
					!slices.Equal(s.MatchArgs[0].Values, []string{"7", "1099511627776"}) || !slices.Equal(s.MatchArgs[1].Values, []string{"8388609"}) {
					t.Errorf("%s: got %+v", k.Call, s)
				}
			}
		}
	}
	// The runner's credentials and the files that steps may not change are
	// blocked by different entries of the job's policy.
	p.Files.Secrets = map[uint64]string{9: "/r/.credentials"}
	for _, tt := range []struct {
		files, secrets bool
		want           string
		mode           tetragon.TracingPolicyMode
	}{
		{false, false, "Post Post", tetragon.TracingPolicyMode_TP_MODE_MONITOR_ONLY},
		{false, true, "Post Override", tetragon.TracingPolicyMode_TP_MODE_ENFORCE},
		{true, false, "Override Post", tetragon.TracingPolicyMode_TP_MODE_ENFORCE},
		{true, true, "Override Override", tetragon.TracingPolicyMode_TP_MODE_ENFORCE},
	} {
		p.Files.Block, p.Secrets = tt.files, tt.secrets
		if list, err = p.policies(); err != nil {
			t.Fatal(err)
		}
		s := parse(t, list[1]).Spec.Kprobes[0].Selectors
		if len(s) != 2 || s[0].MatchActions[0].Action+" "+s[1].MatchActions[0].Action != tt.want || list[1].mode != tt.mode ||
			!slices.Equal(s[1].MatchArgs[0].Values, []string{"9"}) || !slices.Equal(s[1].MatchPIDs[0].Values, p.RunnerPIDs) {
			t.Errorf("%+v: got %+v", tt, s)
		}
	}

	for name, change := range map[string]func(p *Protection){
		"path that changes the policy": func(p *Protection) { p.RunnerRoot = "/x\"\n- evil" },
		"no runner":                    func(p *Protection) { p.RunnerPIDs = nil },
		"no program":                   func(p *Protection) { p.Runner = nil },
	} {
		p := protection()
		if change(p); true {
			if _, err := p.policies(); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	}
}

func TestProgramEvents(t *testing.T) {
	m := monitor.New(runnerlog.New(), time.Now(), []int{workerPID})
	h := &Handler{Monitor: m, Self: []int{agentPID}}
	m.WatchRoot(time.Now().Add(-time.Minute))
	id := func(n uint32) *tetragon.KprobeArgument {
		return &tetragon.KprobeArgument{Arg: &tetragon.KprobeArgument_UintArg{UintArg: n}}
	}
	start := func(path string, uid, euid uint32) {
		h.Handle(event("security_bprm_check", process(100, "/usr/bin/bash", "-c plantedSecret"), started(path), id(uid), id(euid)))
	}
	start("/usr/bin/id", 1001, 1001)
	start("/usr/bin/cat", 1001, 0)
	start("/usr/bin/ls", 0, 0)
	r := m.Report(time.Now())
	var programs, alerts []string
	for _, p := range r.Programs {
		programs = append(programs, p.Program)
	}
	for _, a := range r.Alerts {
		alerts = append(alerts, a.Name+" "+a.Detail)
	}
	if len(r.Programs) != 0 || len(alerts) != 0 {
		t.Errorf("without steps, nothing is known to be the job's: %q, %q", programs, alerts)
	}

	log := runnerlog.New()
	log.Line("["+time.Now().UTC().Add(-time.Minute).Format("2006-01-02 15:04:05Z")+" INFO StepsRunner] Processing step: DisplayName='Run x'", time.Now())
	m = monitor.New(log, time.Now(), []int{workerPID})
	m.WatchRoot(time.Now().Add(-time.Minute))
	h.Monitor = m
	start("/usr/bin/id", 1001, 1001)
	start("/usr/bin/cat", 1001, 0)
	start("/usr/bin/ls", 0, 0)
	r = m.Report(time.Now())
	for _, p := range r.Programs {
		programs = append(programs, p.Program+" "+p.StartedBy+p.Args)
	}
	for _, a := range r.Alerts {
		alerts = append(alerts, a.Name+" "+a.Detail)
	}
	slices.Sort(alerts)
	if want := []string{"/usr/bin/id /usr/bin/bash", "/usr/bin/cat /usr/bin/bash", "/usr/bin/ls /usr/bin/bash"}; !slices.Equal(programs, want) {
		t.Errorf("got %q", programs)
	}
	if want := []string{"root-gained /usr/bin/cat", "root-gained /usr/bin/ls"}; !slices.Equal(alerts, want) {
		t.Errorf("got %q", alerts)
	}
}

func TestHiddenProgramEvents(t *testing.T) {
	log := runnerlog.New()
	log.Line("["+time.Now().UTC().Add(-time.Minute).Format("2006-01-02 15:04:05Z")+" INFO StepsRunner] Processing step: DisplayName='Run x'", time.Now())
	for _, hidden := range []bool{false, true} {
		m := monitor.New(log, time.Now(), []int{workerPID})
		h := &Handler{Monitor: m}
		start := func(policy string, action tetragon.KprobeAction, links int32) {
			ev := event("security_bprm_check", process(100, "/usr/bin/curl", "-u me:hunter2"), started(""), num(1001), num(1001), num(links))
			ev.GetProcessKprobe().PolicyName, ev.GetProcessKprobe().Action = policy, action
			h.Handle(ev)
		}
		h.Protect(&Protection{Hidden: hidden})
		start(attributionPolicy, tetragon.KprobeAction_KPROBE_ACTION_POST, 0)
		if hidden { // both tell of the same program
			start(programsPolicy, tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE, 0)
		}
		r := m.Report(time.Now())
		if len(r.Alerts) != 1 || r.Alerts[0].Name != "hidden-program" || r.Alerts[0].Blocked != hidden || r.Alerts[0].Count != 1 || r.Alerts[0].Args != "-u ***" {
			t.Errorf("got %+v", r.Alerts)
		}
	}
	// The arguments of the dynamic loader come in an event of their own.
	const ld = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
	for args, want := range map[string]int{"--version": 0, "/tmp/miner": 1, "": 0, "truncated": 1} {
		m := monitor.New(log, time.Now(), []int{workerPID})
		h := &Handler{Monitor: m}
		h.Handle(event("security_bprm_check", process(100, "/usr/bin/uv", "python find"), started(ld), num(1001), num(1001), num(1)))
		p := process(100, ld, args)
		if args == "truncated" {
			p.Arguments, p.Flags = "", "execve errorArgs"
		}
		h.Handle(&tetragon.GetEventsResponse{Event: &tetragon.GetEventsResponse_ProcessExec{ProcessExec: &tetragon.ProcessExec{Process: p}}})
		if r := m.Report(time.Now().Add(time.Minute)); len(r.Alerts) != want {
			t.Errorf("%q: got %+v", args, r.Alerts)
		}
	}
	// This one is said by name, because it has the job's secrets.
	m := monitor.New(log, time.Now(), []int{workerPID})
	h := &Handler{Monitor: m, Runner: []int{workerPID}}
	h.Handle(event("security_file_open", process(100, "/usr/bin/curl", ""), file("/proc/50/environ"), num(1)))
	if r := m.Report(time.Now()); len(r.Alerts) != 1 || r.Alerts[0].Name != "process-environment-access" || r.Alerts[0].Detail != "of the GitHub runner" {
		t.Errorf("got %+v", r.Alerts)
	}
}

func TestRestrictedEvents(t *testing.T) {
	log := runnerlog.New()
	log.Line("["+time.Now().UTC().Add(-time.Minute).Format("2006-01-02 15:04:05Z")+" INFO StepsRunner] Processing step: DisplayName='Run x'", time.Now())
	const override, post = tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE, tetragon.KprobeAction_KPROBE_ACTION_POST
	for _, restrict := range []bool{false, true} {
		m := monitor.New(log, time.Now(), []int{workerPID})
		h := &Handler{Monitor: m}
		send := func(policy string, action tetragon.KprobeAction, function string, args ...*tetragon.KprobeArgument) {
			ev := event(function, process(100, "/usr/bin/curl", "-u me:hunter2"), args...)
			ev.GetProcessKprobe().PolicyName, ev.GetProcessKprobe().Action = policy, action
			h.Handle(ev)
		}
		run := func(path string, blocked bool) {
			action := post
			if blocked && restrict {
				action = override
			}
			// Both policies tell of it once the second one is there.
			if restrict {
				send(programsPolicy, action, "security_bprm_check", started(path), num(1001), num(1001), num(1))
			}
			send(attributionPolicy, post, "security_bprm_check", started(path), num(1001), num(1001), num(1))
		}
		send(attributionPolicy, post, "security_bprm_check", started("/usr/bin/early"), num(1001), num(1001), num(1))
		allow := []string{"/usr/*"}
		h.Protect(&Protection{Programs: &policy.Programs{Allow: &allow}, NoRareFeatures: true, Restrict: restrict})
		run("/usr/bin/id", false)
		run("/tmp/evil", true)
		run("", true)
		action := post
		if restrict {
			action = override
		}
		send(featuresPolicy, action, "security_create_user_ns")
		send(featuresPolicy, action, "__x64_sys_io_uring_setup")
		// Node.js always tries, and goes on without it.
		node := event("__x64_sys_io_uring_setup", process(101, "/usr/local/bin/node", ""))
		node.GetProcessKprobe().PolicyName, node.GetProcessKprobe().Action = featuresPolicy, action
		h.Handle(node)
		send(featuresPolicy, action, "security_socket_create", num(38))
		send(featuresPolicy, action, "security_socket_create", num(99))

		r := m.Report(time.Now())
		var programs, alerts []string
		for _, p := range r.Programs {
			programs = append(programs, fmt.Sprint(p.Program, " ", p.Count))
		}
		for _, a := range r.Alerts {
			if alerts = append(alerts, a.Name+" "+a.Detail); a.Blocked != restrict || a.Count != 1 || a.Args != "-u ***" {
				t.Errorf("got %+v", a)
			}
		}
		want := []string{"/usr/bin/early 1", "/usr/bin/id 1", "/tmp/evil 1", "(path too long) 1"}
		if restrict {
			want = want[:2]
		}
		if !slices.Equal(programs, want) {
			t.Errorf("got %q, want %q", programs, want)
		}
		if want := []string{
			"program-not-allowed /tmp/evil", "hidden-program its path is too long to read", "kernel-feature-not-allowed a user namespace",
			"kernel-feature-not-allowed io_uring", "kernel-feature-not-allowed a kernel crypto (AF_ALG) socket", "kernel-feature-not-allowed an unusual (family 99) socket",
		}; !slices.Equal(alerts, want) {
			t.Errorf("got %q", alerts)
		}
	}
}

func TestSettingEvents(t *testing.T) {
	var got []string
	h := &Handler{Monitor: monitor.New(runnerlog.New(), time.Now(), nil)}
	h.Protect(&Protection{SettingOpened: func(_ time.Time, chain monitor.Chain, name string) { got = append(got, chain[0].Binary+" "+name) }})
	for _, name := range []string{"/w/_temp/_runner_file_commands/set_env_1", "/github/file_commands/add_path_2"} {
		h.Handle(event("security_file_open", process(7, "/usr/bin/tee", ""), file(name), num(2)))
		h.Handle(event("security_file_open", process(7, "/usr/bin/cat", ""), file(name), num(1)))
	}
	if want := []string{"/usr/bin/tee set_env_1", "/usr/bin/tee add_path_2"}; !slices.Equal(got, want) || len(h.Monitor.Report(time.Now()).Alerts) != 0 {
		t.Errorf("got %q", got)
	}
}

func TestRunnerFileEvents(t *testing.T) {
	var got []string
	log := runnerlog.New()
	log.Line("["+time.Now().UTC().Add(-time.Minute).Format("2006-01-02 15:04:05Z")+" INFO StepsRunner] Processing step: DisplayName='Run x'", time.Now())
	h := &Handler{Monitor: monitor.New(log, time.Now(), []int{workerPID})}
	files := &Files{Block: true, Changed: func(_ time.Time, chain monitor.Chain, blocked bool, paths ...string) {
		got = append(got, fmt.Sprintln(chain[0].PID, chain[0].Args, blocked, paths))
	}}
	dentry := func(path string) *tetragon.KprobeArgument {
		return &tetragon.KprobeArgument{Arg: &tetragon.KprobeArgument_PathArg{PathArg: &tetragon.KprobePath{Path: path}}}
	}
	send := func(function string, action tetragon.KprobeAction, args ...*tetragon.KprobeArgument) {
		ev := event(function, process(7, "/usr/bin/curl", "-u me:hunter2"), args...)
		ev.GetProcessKprobe().PolicyName, ev.GetProcessKprobe().Action = runnerPolicy, action
		h.Handle(ev)
	}
	send("security_file_open", tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE, dentry("/a")) // not expected yet
	h.Protect(&Protection{Files: files})
	send("security_file_open", tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE, dentry("/a"))
	send("security_inode_rename", tetragon.KprobeAction_KPROBE_ACTION_POST, dentry("/a"), dentry("/b"))
	if want := []string{"7 -u *** true [/a]\n", "7 -u *** false [/a /b]\n"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}

	// The runner's credentials under another name. Two policies tell of them
	// under their own.
	files.Secrets = map[uint64]string{9: "/r/.credentials"}
	h.Protect(&Protection{Files: files, Secrets: true})
	inode := func(n uint64) *tetragon.KprobeArgument {
		return &tetragon.KprobeArgument{Arg: &tetragon.KprobeArgument_SizeArg{SizeArg: n}}
	}
	send("security_file_open", tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE, dentry("/tmp/link"), inode(9))
	send("security_file_open", tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE, dentry("/r/.credentials"), inode(9))
	h.Handle(event("security_file_open", process(7, "/usr/bin/curl", ""), file("/r/.credentials"), num(1)))
	h.Handle(event("security_file_open", process(7, "/usr/bin/curl", ""), file("/r/.credentials_rsaparams"), num(1)))
	var alerts []string
	for _, a := range h.Monitor.Report(time.Now()).Alerts {
		alerts = append(alerts, fmt.Sprint(a.Name, " ", a.Detail, " ", a.Blocked, " ", a.Count))
	}
	if want := []string{"credential-access /r/.credentials true 2", "credential-access /r/.credentials_rsaparams false 1"}; !slices.Equal(alerts, want) || len(got) != 2 {
		t.Errorf("got %q and %q", alerts, got)
	}
}

func TestCheckPolicies(t *testing.T) {
	want := map[string]tetragon.TracingPolicyMode{egressPolicy: tetragon.TracingPolicyMode_TP_MODE_ENFORCE}
	status := func(name string, state tetragon.TracingPolicyState, mode tetragon.TracingPolicyMode) []*tetragon.TracingPolicyStatus {
		return []*tetragon.TracingPolicyStatus{{Name: name, State: state, Mode: mode}}
	}
	const on, enforce = tetragon.TracingPolicyState_TP_STATE_ENABLED, tetragon.TracingPolicyMode_TP_MODE_ENFORCE
	if err := checkPolicies(status(egressPolicy, on, enforce), want); err != nil {
		t.Error(err)
	}
	for name, list := range map[string][]*tetragon.TracingPolicyStatus{
		"removed":      status("other", on, enforce),
		"disabled":     status(egressPolicy, tetragon.TracingPolicyState_TP_STATE_DISABLED, enforce),
		"only reports": status(egressPolicy, on, tetragon.TracingPolicyMode_TP_MODE_MONITOR),
	} {
		if err := checkPolicies(list, want); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func archive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(data))
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestInstall(t *testing.T) {
	good := archive(t, map[string]string{
		"tetragon-v1/usr/local/bin/tetragon":                      "program",
		"tetragon-v1/usr/local/lib/tetragon/bpf/a.o":              "object",
		"tetragon-v1/usr/local/bin/tetra":                         "unused",
		"tetragon-v1/../../../etc/usr/local/lib/tetragon/bpf/b.o": "outside",
	})
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch {
		case r.URL.Path == "/flaky" && calls == 1:
			w.WriteHeader(http.StatusBadGateway)
		case r.URL.Path == "/missing":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.Write(good)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	if err := install(context.Background(), srv.Client(), srv.URL+"/flaky", sum(good), dir); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("made %d requests, want one retry", calls)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "tetragon")); string(b) != "program" {
		t.Errorf("program is %q", b)
	}
	var names []string
	filepath.WalkDir(filepath.Dir(dir), func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			names = append(names, filepath.Base(p))
		}
		return nil
	})
	if want := []string{"a.o", "b.o", "tetragon"}; !slices.Equal(names, want) {
		t.Errorf("files %q, want %q", names, want)
	}

	calls = 0
	empty := t.TempDir()
	err := install(context.Background(), srv.Client(), srv.URL+"/x", strings.Repeat("0", 64), empty)
	if !errors.Is(err, fetch.ErrChecksum) || calls != 1 {
		t.Errorf("wrong checksum: %v after %d requests", err, calls)
	}
	filepath.WalkDir(empty, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			t.Errorf("%s was written despite the wrong checksum", p)
		}
		return nil
	})
}

func TestParseLost(t *testing.T) {
	const metrics = `# HELP tetragon_bpf_missed_events_total x
tetragon_bpf_missed_events_total{error="ENOSPC",opcode="13"} 2
tetragon_bpf_missed_events_total{error="ENOSPC",opcode="5"} 1
tetragon_observer_ringbuf_events_lost_total 4
tetragon_observer_ringbuf_events_received_total 1e+06
tetragon_observer_ringbuf_queue_events_lost_total 0
tetragon_notify_overflowed_events_total 8
`
	if n, err := parseLost(strings.NewReader(metrics)); n != 15 || err != nil {
		t.Errorf("got %d, %v", n, err)
	}
	if _, err := parseLost(strings.NewReader("other 1\n")); err == nil {
		t.Error("missing metrics must be an error, not zero")
	}
}

func TestDNSEvents(t *testing.T) {
	m := monitor.New(runnerlog.New(), time.Now(), nil)
	h := &Handler{Monitor: m, Self: []int{agentPID}}
	send := func(call string, p *tetragon.Process, arg *tetragon.KprobeArgument) {
		ev := event(call, p, arg)
		ev.GetProcessKprobe().PolicyName = dnsPolicy
		h.Handle(ev)
	}
	const server = "127.0.0.53"
	udp := skb("IPPROTO_UDP", server, 53)
	udp.GetSkbArg().Saddr, udp.GetSkbArg().Sport = "127.0.0.1", 4001
	send("ip_send_skb", process(100, "/usr/bin/dig", ""), udp)
	tcp := sock("::ffff:"+server, 53)
	tcp.GetSockArg().Saddr, tcp.GetSockArg().Sport = "::ffff:127.0.0.1", 4001
	send("tcp_connect", process(101, "/usr/bin/kdig", ""), tcp)
	own := skb("IPPROTO_UDP", server, 53)
	own.GetSkbArg().Saddr, own.GetSkbArg().Sport = "127.0.0.1", 4002
	send("ip_send_skb", process(agentPID, "/agent", ""), own)

	for i, tt := range []struct {
		protocol, client, want string
	}{{"udp", "127.0.0.1:4001", "/usr/bin/dig"}, {"tcp", "127.0.0.1:4001", "/usr/bin/kdig"}, {"udp", "127.0.0.1:4002", ""}} {
		name := fmt.Sprintf("%d.example", i)
		m.Lookup(monitor.Lookup{Time: time.Now(), Name: name, Type: "A", Flow: monitor.Flow{
			Protocol: tt.protocol, Client: netip.MustParseAddrPort(tt.client), Server: netip.MustParseAddrPort(server + ":53"),
		}})
		found := false
		for _, l := range m.Report(time.Now()).Lookups {
			if l.Name == name {
				found = true
				if l.Program != tt.want {
					t.Errorf("%s from %s was sent by %q, want %q", tt.protocol, tt.client, l.Program, tt.want)
				}
			}
		}
		if !found {
			t.Errorf("%s is missing", name)
		}
	}
	// These events are for matching only.
	if n := len(m.Report(time.Now()).Connections); n != 0 {
		t.Errorf("%d connections were recorded", n)
	}
}

func TestPlainList(t *testing.T) {
	ps := monitor.Process{Binary: "/usr/bin/ps"}
	for args, want := range map[string]bool{
		"": true, "aux": true, "-aux": true, "-ef": true, "-efww": true, "-ef --forest": true, "-e -o pid,args": true, "-eo pid,comm --sort=-pcpu": true,
		"-axo pid,args": true, "axo pid=,stat= -o etime": true, "-p 12,13 -o etime,command": true, "-A": true,
		"e": false, "auxe": false, "-axe": false, "-auxe": false, "-ef -x": false, "-ax -e": false, "-eo cmd -ef -T": false, "-e -u nobody": false,
		"-eo environ": false, "-o pid,environ": false, "aux e": false,
	} {
		if got := listsProcesses(ps, args); got != want {
			t.Errorf("ps %s: got %v", args, got)
		}
	}
	if listsProcesses(monitor.Process{Binary: "/usr/bin/ps", Container: "a"}, "aux") {
		t.Error("a container's own ps is trusted")
	}
}

func TestProcessListsRaiseNoAlert(t *testing.T) {
	log := runnerlog.New()
	log.Line("["+time.Now().UTC().Add(-time.Minute).Format("2006-01-02 15:04:05Z")+" INFO StepsRunner] Processing step: DisplayName='Run x'", time.Now())
	for _, tt := range []struct {
		program, args string
		alerts        int
	}{
		{"/usr/bin/ps", "-axo pid:11,etime:11,command", 0},
		{"/usr/bin/ps", "auxe", 1},
		{"/tmp/ps", "aux", 1},
	} {
		m := monitor.New(log, time.Now(), []int{workerPID})
		h := &Handler{Monitor: m, Runner: []int{workerPID}}
		h.Handle(event("security_file_open", process(100, tt.program, tt.args), file("/proc/50/environ"), num(1)))
		if n := len(m.Report(time.Now()).Alerts); n != tt.alerts {
			t.Errorf("%s %s: got %d alerts, want %d", tt.program, tt.args, n, tt.alerts)
		}
	}
}
