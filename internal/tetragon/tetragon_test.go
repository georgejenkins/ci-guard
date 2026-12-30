package tetragon

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/georgejenkins/musical-spork/internal/fetch"
	"github.com/georgejenkins/musical-spork/internal/monitor"
	"github.com/georgejenkins/musical-spork/internal/runnerlog"
)

const (
	agentPID  = 10
	workerPID = 50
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
func handle(events ...*tetragon.GetEventsResponse) (lines []string, canaries int) {
	m := monitor.New(runnerlog.New(), time.Now(), nil)
	h := &Handler{Monitor: m, Self: []int{agentPID}, Runner: []int{workerPID}, Canary: func() { canaries++ }}
	for _, e := range events {
		h.Handle(e)
	}
	r := m.Report(time.Now())
	for _, c := range r.Connections {
		lines = append(lines, fmt.Sprintf("%s %s %d %s", c.Protocol, c.Address, c.Port, c.Args))
	}
	for _, a := range r.Alerts {
		lines = append(lines, strings.TrimSpace(a.Name+" "+a.Detail))
	}
	return lines, canaries
}

func TestHandle(t *testing.T) {
	curl := process(100, "/usr/bin/curl", "-u me:hunter2 https://example.com/?k=hunter2")
	inContainer := process(101, "/x", "")
	inContainer.Docker = "0123456789012345678901234567890"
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
		{"other memory", event("security_ptrace_access_check", inContainer, num(77), num(18)), []string{"process-memory-access process 77"}},
		{"own memory", event("security_ptrace_access_check", inContainer, num(101), num(18)), nil},
		{"ebpf", event("security_bpf", inContainer, num(5)), []string{"ebpf-load"}},
		{"module file", event("security_kernel_read_file", inContainer, file("/tmp/x.ko"), num(2)), []string{"kernel-module-load /tmp/x.ko"}},
		{"module data", event("security_kernel_load_data", inContainer, num(2)), []string{"kernel-module-load"}},
		{"credentials", event("security_file_open", inContainer, file("/root/.ssh/id_rsa")), []string{"credential-access /root/.ssh/id_rsa"}},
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
	h.Handle(event("security_bprm_creds_for_exec", process(100, "/usr/bin/bash", "")))
	connect := event("tcp_connect", process(100, "/usr/bin/curl", ""), sock("198.51.100.1", 443))
	connect.GetProcessKprobe().Parent = process(1, "/usr/lib/systemd/systemd", "")
	h.Handle(connect)
	r := m.Report(time.Now())
	if len(r.Connections) != 1 || r.Connections[0].Source != monitor.SourceStep || len(r.Alerts) != 0 {
		t.Errorf("got %+v, alerts %+v", r.Connections, r.Alerts)
	}
}

func TestPoliciesOnlyObserve(t *testing.T) {
	ps, err := policies("/home/runner/actions runner")
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 4 {
		t.Errorf("got %d policies", len(ps))
	}
	for name, text := range ps {
		var doc struct {
			Metadata struct{ Name string }
			Spec     struct {
				Kprobes []struct {
					Selectors []struct {
						MatchActions []struct{ Action string } `yaml:"matchActions"`
					}
				}
			}
		}
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if doc.Metadata.Name != name || len(doc.Spec.Kprobes) == 0 {
			t.Errorf("%s: name is %q, %d hooks", name, doc.Metadata.Name, len(doc.Spec.Kprobes))
		}
		for _, k := range doc.Spec.Kprobes {
			for _, s := range k.Selectors {
				for _, a := range s.MatchActions {
					if a.Action != "Post" {
						t.Errorf("%s: action %s would do more than observe", name, a.Action)
					}
				}
			}
		}
		if strings.Contains(text, "RUNNER_ROOT}}") && !strings.Contains(text, "# {{RUNNER_ROOT}}") {
			t.Errorf("%s: placeholder left", name)
		}
	}
	if !strings.Contains(ps[secretsPolicy], `"/home/runner/actions runner/.credentials"`) {
		t.Error("the runner's path is missing")
	}
	if _, err := policies("/x\"\n- evil"); err == nil {
		t.Error("a path that could change the policy was accepted")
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
`
	if n, err := parseLost(strings.NewReader(metrics)); n != 7 || err != nil {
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
