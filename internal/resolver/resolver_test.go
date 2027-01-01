package resolver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/netfilter"
)

// inNamespace runs the calling test again in a network of its own, so that it
// can change firewall rules. It returns true in that copy.
func inNamespace(t *testing.T) bool {
	t.Helper()
	const env = "CI_GUARD_TEST_NAMESPACE"
	if os.Getenv(env) != "" {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		ifr, _ := unix.NewIfreq("lo")
		ifr.SetUint16(unix.IFF_UP)
		if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
			t.Fatal(err)
		}
		return true
	}
	if os.Geteuid() != 0 {
		t.Skip("this test needs root; run go test -exec sudo")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), env+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
	return false
}

// start opens a resolver and sends every query to it. stop undoes both, in the
// order that leaves no query without an answer.
func start(t *testing.T, o Options) (r *Resolver, stop func()) {
	t.Helper()
	r, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := netfilter.Apply(netfilter.Rules{DNS: r.Port()})
	if err != nil {
		t.Fatal(err)
	}
	if err := netfilter.Forget(); err != nil {
		t.Fatal(err)
	}
	return r, func() {
		rules.Close()
		netfilter.Forget()
		r.Close()
	}
}

// serve starts a DNS server that answers every A query with one address, and
// every other type with an HTTPS record.
func serve(t *testing.T, address string, answer [4]byte) {
	t.Helper()
	reply := func(msg []byte) []byte {
		var m dnsmessage.Message
		if err := m.Unpack(msg); err != nil {
			t.Error(err)
			return nil
		}
		m.Response = true
		q := m.Questions[0]
		if q.Type == dnsmessage.TypeA {
			m.Answers = []dnsmessage.Resource{{Header: header(q.Name.String(), q.Type), Body: &dnsmessage.AResource{A: answer}}}
		} else {
			m.Answers = []dnsmessage.Resource{{Header: header(q.Name.String(), typeHTTPS), Body: &dnsmessage.UnknownResource{Type: typeHTTPS, Data: []byte{0, 1, 0}}}}
		}
		return pack(t, m)
	}
	pc, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(reply(buf[:n]), from)
		}
	}()
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					msg, err := readFrame(c)
					if err != nil {
						return
					}
					writeFrame(c, reply(msg))
				}
			}()
		}
	}()
}

type recorder struct {
	mu   sync.Mutex
	list []Query
}

func (r *recorder) log(q Query) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.list = append(r.list, q)
}

// wait returns the query for a name.
func (r *recorder) wait(t *testing.T, name string) Query {
	t.Helper()
	for range 100 {
		r.mu.Lock()
		for _, q := range r.list {
			if q.Name == name {
				r.mu.Unlock()
				return q
			}
		}
		r.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%q was not recorded; got %+v", name, r.list)
	return Query{}
}

func (r *recorder) all() []Query {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.list)
}

func exchange(t *testing.T, conn net.Conn, msg []byte) answer {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("no answer from %v: %v", conn.RemoteAddr(), err)
	}
	if messageID(buf[:n]) != messageID(msg) {
		t.Fatal("the answer is for another query")
	}
	return readAnswer(buf[:n])
}

func dial(t *testing.T, network, address string) net.Conn {
	t.Helper()
	conn, err := net.Dial(network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestResolver(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	one, two, six := [4]byte{192, 0, 2, 1}, [4]byte{192, 0, 2, 2}, [4]byte{192, 0, 2, 6}
	serve(t, "127.0.0.53:53", one)
	serve(t, "127.9.9.9:53", two)
	servers := []struct {
		address string
		want    [4]byte
	}{{"127.0.0.53:53", one}, {"127.9.9.9:53", two}}
	if fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0); err == nil {
		unix.Close(fd)
		serve(t, "[::1]:53", six)
		servers = append(servers, servers[0])
		servers[2].address, servers[2].want = "[::1]:53", six
	} else {
		t.Log("this kernel has no IPv6, so it isn't tested")
	}
	rec := new(recorder)
	r, stop := start(t, Options{Log: rec.log})
	defer stop()

	is := func(a answer, want [4]byte) bool { return len(a.addrs) == 1 && a.addrs[0] == netip.AddrFrom4(want) }

	// Each query still reaches the server that the program chose.
	for i, tt := range servers {
		conn := dial(t, "udp", tt.address)
		name := fmt.Sprintf("udp%d.example", i)
		if a := exchange(t, conn, ask(t, uint16(i), name+".", dnsmessage.TypeA)); !is(a, tt.want) {
			t.Errorf("%s answered %+v", tt.address, a)
		}
		q := rec.wait(t, name)
		if q.Server.String() != tt.address || q.Client.String() != conn.LocalAddr().String() || q.Protocol != "udp" || q.Type != "A" || q.Result != "NOERROR" || len(q.Addrs) != 1 {
			t.Errorf("recorded %+v for a query from %s to %s", q, conn.LocalAddr(), tt.address)
		}
	}

	// One socket may ask two servers.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for i, tt := range servers[:2] {
		to, _ := net.ResolveUDPAddr("udp4", tt.address)
		name := fmt.Sprintf("shared%d.example", i)
		pc.WriteTo(ask(t, uint16(i), name+".", dnsmessage.TypeA), to)
		pc.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4096)
		n, from, err := pc.ReadFrom(buf)
		if err != nil || from.String() != tt.address || !is(readAnswer(buf[:n]), tt.want) {
			t.Errorf("asking %s: got an answer from %v, %v", tt.address, from, err)
		}
		if q := rec.wait(t, name); q.Client.String() != pc.LocalAddr().String() || q.Server.String() != tt.address {
			t.Errorf("recorded %+v", q)
		}
	}

	// HTTPS records are removed.
	conn := dial(t, "udp", "127.0.0.53:53")
	if a := exchange(t, conn, ask(t, 5, "https.example.", typeHTTPS)); a.remove || a.result != "NOERROR" {
		t.Errorf("got %+v", a)
	}
	if a := exchange(t, conn, ask(t, 6, "any.example.", 255)); a.remove {
		t.Errorf("got %+v", a)
	}
	if q := rec.wait(t, "https.example"); q.Type != "HTTPS" {
		t.Errorf("recorded %+v", q)
	}

	// A server that isn't there fails at once.
	start := time.Now()
	if a := exchange(t, dial(t, "udp", "127.1.1.1:53"), ask(t, 8, "nobody.example.", dnsmessage.TypeA)); a.result != "SERVFAIL" || time.Since(start) > 2*time.Second {
		t.Errorf("got %+v after %s", a, time.Since(start))
	}

	// Several queries over one TCP connection, whose client stops sending
	// before it reads the answers.
	tcp := dial(t, "tcp", "127.9.9.9:53").(*net.TCPConn)
	var out []byte
	for i := range 3 {
		var b bytes.Buffer
		writeFrame(&b, ask(t, uint16(100+i), fmt.Sprintf("tcp%d.example.", i), dnsmessage.TypeA))
		out = append(out, b.Bytes()...)
	}
	tcp.Write(out)
	tcp.CloseWrite()
	tcp.SetDeadline(time.Now().Add(5 * time.Second))
	for i := range 3 {
		msg, err := readFrame(tcp)
		if err != nil || !is(readAnswer(msg), two) {
			t.Fatalf("answer %d: %v", i, err)
		}
		if q := rec.wait(t, fmt.Sprintf("tcp%d.example", i)); q.Protocol != "tcp" || q.Server.String() != "127.9.9.9:53" || q.Client.String() != tcp.LocalAddr().String() {
			t.Errorf("recorded %+v", q)
		}
	}
	if _, err := readFrame(tcp); !errors.Is(err, io.EOF) {
		t.Errorf("the connection stays open: %v", err)
	}

	// Another protocol on this port keeps working.
	l, err := net.Listen("tcp", "127.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			io.Copy(c, c)
			c.Close()
		}
	}()
	echo := dial(t, "tcp", "127.8.8.8:53").(*net.TCPConn)
	echo.SetDeadline(time.Now().Add(5 * time.Second))
	hello := "SSH-2.0-a banner that is not DNS\r\n"
	io.WriteString(echo, hello)
	echo.CloseWrite()
	if got, err := io.ReadAll(echo); string(got) != hello {
		t.Errorf("got %q, %v", got, err)
	}
	if q := rec.wait(t, ""); q.Server.String() != "127.8.8.8:53" {
		t.Errorf("recorded %+v", q)
	}

	// Nobody can use the resolver's own port.
	direct := dial(t, "udp", fmt.Sprintf("127.0.0.1:%d", r.port))
	direct.SetDeadline(time.Now().Add(300 * time.Millisecond))
	direct.Write(ask(t, 9, "direct.example.", dnsmessage.TypeA))
	if n, err := direct.Read(make([]byte, 512)); err == nil {
		t.Errorf("got %d bytes", n)
	}

	// This process's own lookups aren't recorded.
	d := netfilter.Dialer(nil)
	c, err := d.Dial("udp", "127.0.0.53:53")
	if err != nil {
		t.Fatal(err)
	}
	if a := exchange(t, c, ask(t, 10, "own.example.", dnsmessage.TypeA)); !is(a, one) {
		t.Errorf("got %+v", a)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := r.Check(ctx); err != nil {
		t.Error(err)
	}
	list := rec.all()
	for _, q := range list {
		if strings.HasSuffix(q.Name, ".invalid") || q.Name == "own.example" || q.Name == "direct.example" {
			t.Errorf("recorded %+v", q)
		}
	}
	if want := 9 + len(servers); len(list) != want {
		t.Errorf("recorded %d queries, not %d: %+v", len(list), want, list)
	}
}

func TestResolverLoad(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	serve(t, "127.0.0.53:53", [4]byte{192, 0, 2, 1})
	rec := new(recorder)
	r, stop := start(t, Options{Log: rec.log})
	defer stop()
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			conn := dial(t, "udp", "127.0.0.53:53")
			for j := range 100 {
				exchange(t, conn, ask(t, uint16(j), fmt.Sprintf("n%d-%d.example.", i, j), dnsmessage.TypeA))
			}
		})
	}
	wg.Wait()
	if n := len(rec.all()); n != 5000 || r.Dropped() != 0 {
		t.Errorf("recorded %d of 5000, dropped %d", n, r.Dropped())
	}
}

// fewPorts leaves programs only 64 ports, so that each is used often. The
// kernel remembers where a port's last query went, as long as some address
// translation is in use. On a runner, Docker's rules see to that.
func fewPorts(t *testing.T) {
	t.Helper()
	// Any address translation will do. This has no effect on its own.
	conn := &nftables.Conn{}
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "docker"})
	chain := conn.AddChain(&nftables.Chain{Name: "output", Table: table, Type: nftables.ChainTypeNAT, Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityNATDest})
	conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_SCTP}},
		&expr.Redir{},
	}})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_local_port_range", []byte("40000 40063"), 0); err != nil {
		t.Fatal(err)
	}
}

// eachPort sends queries from more sockets than there are ports.
func eachPort(t *testing.T, prefix string) (names []string) {
	t.Helper()
	for i := range 200 {
		name := fmt.Sprintf("%s%d.example", prefix, i)
		names = append(names, name)
		conn, err := net.Dial("udp", "127.0.0.53:53")
		if err != nil {
			t.Fatal(err)
		}
		if a := exchange(t, conn, ask(t, uint16(i), name+".", dnsmessage.TypeA)); len(a.addrs) != 1 {
			t.Fatalf("%s: got %+v", name, a)
		}
		conn.Close()
	}
	return names
}

func TestPortsUsedAgain(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	fewPorts(t)
	serve(t, "127.0.0.53:53", [4]byte{192, 0, 2, 1})
	eachPort(t, "before")
	rec := new(recorder)
	r, stop := start(t, Options{Log: rec.log})
	for i, name := range eachPort(t, "during") {
		rec.wait(t, name)
		// The agent's own lookups must not leave traces either.
		if i < 100 {
			conn, err := netfilter.Dialer(nil).Resolver.Dial(t.Context(), "udp", "127.0.0.53:53")
			if err != nil {
				t.Fatal(err)
			}
			exchange(t, conn, ask(t, uint16(i), "own.example.", dnsmessage.TypeA))
			conn.Close()
		}
	}
	for _, name := range eachPort(t, "again") {
		rec.wait(t, name)
	}
	for range 50 {
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		if err := r.Check(ctx); err != nil {
			t.Error(err)
		}
		cancel()
	}
	stop()
	eachPort(t, "after")
	if n := len(rec.all()); n != 400 {
		t.Errorf("recorded %d queries", n)
	}
}

// If the agent is killed, lookups must work without it.
func TestResolverKilled(t *testing.T) {
	if os.Getenv("CI_GUARD_TEST_VICTIM") != "" {
		start(t, Options{Log: func(q Query) { fmt.Println("recorded", q.Name) }})
		fmt.Println("ready")
		time.Sleep(time.Minute)
		return
	}
	if !inNamespace(t) {
		return
	}
	fewPorts(t)
	serve(t, "127.0.0.53:53", [4]byte{192, 0, 2, 1})
	victim := exec.Command(os.Args[0], "-test.run=^TestResolverKilled$")
	victim.Env = append(os.Environ(), "CI_GUARD_TEST_VICTIM=1")
	out, _ := victim.StdoutPipe()
	if err := victim.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	n, _ := out.Read(buf)
	if string(buf[:n]) != "ready\n" {
		t.Fatalf("got %q", buf[:n])
	}
	exchange(t, dial(t, "udp", "127.0.0.53:53"), ask(t, 1, "before.example.", dnsmessage.TypeA))
	n, _ = out.Read(buf)
	if string(buf[:n]) != "recorded before.example\n" {
		t.Fatalf("got %q", buf[:n])
	}
	go io.Copy(io.Discard, out)
	eachPort(t, "during")
	victim.Process.Kill()
	victim.Wait()
	// The service manager runs this after the agent, however that ended.
	if err := netfilter.Forget(); err != nil {
		t.Fatal(err)
	}
	eachPort(t, "after")
}

func TestBlockedNames(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	one := [4]byte{192, 0, 2, 1}
	serve(t, "127.0.0.53:53", one)
	serve(t, "127.0.0.54:53", one)
	var seen sync.Map // each message that reached a server
	for i, address := range []string{"198.51.100.1:53", "198.51.100.2:53"} {
		addAddress(t, fmt.Sprintf("lo:%d", i+1), strings.TrimSuffix(address, ":53"))
		pc, err := net.ListenPacket("udp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		go func() {
			buf := make([]byte, 4096)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				msg := slices.Clone(buf[:n])
				seen.Store(address, msg)
				msg[2] |= 0x80
				pc.WriteTo(msg, from)
			}
		}()
	}
	rec := new(recorder)
	_, stop := start(t, Options{
		Log: rec.log, Strict: true, Blocked: func(name string) bool { return !strings.HasSuffix(name, "allowed.example") },
		servers: Servers{netip.MustParseAddrPort("198.51.100.1:53")},
	})
	defer stop()

	conn := dial(t, "udp", "127.0.0.53:53")
	if a := exchange(t, conn, ask(t, 1, "www.allowed.example.", dnsmessage.TypeA)); len(a.addrs) != 1 {
		t.Errorf("allowed name: %+v", a)
	}
	for i, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeTXT, typeHTTPS} {
		name := fmt.Sprintf("secret%d.evil.example", i)
		if a := exchange(t, conn, ask(t, 2, name+".", typ)); a.result != "NXDOMAIN" || len(a.addrs) != 0 {
			t.Errorf("%s: %+v", name, a)
		}
		if q := rec.wait(t, name); !q.Blocked {
			t.Errorf("recorded %+v", q)
		}
	}
	tcp := dial(t, "tcp", "127.0.0.53:53")
	tcp.SetDeadline(time.Now().Add(5 * time.Second))
	writeFrame(tcp, ask(t, 3, "tcp.evil.example.", dnsmessage.TypeA))
	if msg, err := readFrame(tcp); err != nil || readAnswer(msg).result != "NXDOMAIN" {
		t.Errorf("over TCP: %v", err)
	}
	if q := rec.wait(t, "tcp.evil.example"); !q.Blocked || q.Protocol != "tcp" {
		t.Errorf("recorded %+v", q)
	}

	// A build can choose neither the server nor anything but the name and type.
	var m dnsmessage.Message
	if err := m.Unpack(ask(t, 4, "WwW.allowed.example.", dnsmessage.TypeTXT)); err != nil {
		t.Fatal(err)
	}
	secret := []byte("ghp_plantedSecret")
	opt := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 1232}
	m.Additionals = []dnsmessage.Resource{
		{Header: opt, Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 65001, Data: secret}}}},
		{Header: header("x.example.", dnsmessage.TypeTXT), Body: &dnsmessage.TXTResource{TXT: []string{string(secret)}}},
	}
	msg := append(pack(t, m), secret...)
	exchange(t, dial(t, "udp", "198.51.100.2:53"), msg)
	if _, ok := seen.Load("198.51.100.2:53"); ok {
		t.Error("a query reached a server that isn't the VM's")
	}
	got, ok := seen.Load("198.51.100.1:53")
	if !ok || bytes.Contains(got.([]byte), secret) || bytes.Contains(got.([]byte), []byte("WwW")) || len(got.([]byte)) != headerSize+21+4+11 {
		t.Errorf("the VM's server got %q", got)
	}

	// Something else than a lookup goes nowhere.
	seen.Clear()
	m.Questions = append(m.Questions, m.Questions[0])
	other := dial(t, "udp", "198.51.100.1:53")
	if a := exchange(t, other, pack(t, m)); a.result != "SERVFAIL" {
		t.Errorf("two questions: %+v", a)
	}
	other.Write(append([]byte{0, 0, 0x28, 0, 0, 1}, secret...))
	raw := dial(t, "tcp", "198.51.100.1:53")
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(raw, "SSH-2.0-"+string(secret))
	if _, err := io.ReadAll(raw); err != nil && !errors.Is(err, unix.ECONNRESET) {
		t.Errorf("another protocol: %v", err)
	}
	seen.Range(func(address, msg any) bool {
		t.Errorf("%s got %q", address, msg)
		return true
	})
}

func TestServers(t *testing.T) {
	const azure, stub, github = "168.63.129.16", "127.0.0.53", "127.0.0.100"
	for _, c := range []struct {
		name         string
		list         []string
		server, want string
	}{
		{"the usual", []string{azure, stub}, stub, stub},
		{"GitHub's own", []string{azure, github, stub, azure}, github, azure},
		{"systemd-resolved, next to GitHub's own", []string{azure, github, stub, azure}, stub, stub},
		{"GitHub's own, without systemd-resolved", []string{github, azure}, github, azure},
		{"the VM's server directly", []string{azure, stub}, azure, azure},
		{"someone else's", []string{azure, stub}, "1.1.1.1", azure},
		{"one that a job runs", []string{azure, stub}, "127.0.0.1", "127.0.0.1"},
		{"only a local one", []string{"127.0.0.1"}, "127.0.0.1", "127.0.0.1"},
		{"only a local one, asked for another", []string{"127.0.0.1"}, "1.1.1.1", "127.0.0.1"},
		{"no settings", nil, "1.1.1.1", "1.1.1.1"},
	} {
		at := func(a string) netip.AddrPort { return netip.MustParseAddrPort(a + ":53") }
		var s Servers
		for _, a := range c.list {
			s = append(s, at(a))
		}
		if got := s.Replace(at(c.server)); got != at(c.want) {
			t.Errorf("%s: got %v, want %s", c.name, got, c.want)
		}
	}
}

// GitHub's DNS server on some hosted runners says that api.github.com is the VM.
func TestDirect(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	const github, own, job, outside, silent = "127.0.0.100:53", "127.0.0.53:53", "127.0.0.101:53", "198.51.100.1:53", "198.51.100.2:53"
	proxy, real := [4]byte{127, 0, 0, 2}, [4]byte{192, 0, 2, 1}
	for _, address := range []string{github, own, job} {
		serve(t, address, proxy)
	}
	for i, address := range []string{outside, silent} {
		addAddress(t, fmt.Sprintf("lo:%d", i+1), strings.TrimSuffix(address, ":53"))
	}
	serve(t, outside, real)
	pc, err := net.ListenPacket("udp", silent) // never answers
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	list := func(addresses ...string) (s Servers) {
		for _, a := range addresses {
			s = append(s, netip.MustParseAddrPort(a))
		}
		return s
	}
	for i, c := range []struct {
		name    string
		direct  bool
		servers Servers
		server  string
		want    [4]byte
	}{
		{"GitHub's own", true, list(outside, github, own), github, real},
		{"nothing reads the requests", false, list(outside, github, own), github, proxy},
		{"systemd-resolved", true, list(outside, github, own), own, proxy},
		{"one that a job runs", true, list(outside, github, own), job, proxy},
		{"no server outside", true, list(github, own), github, proxy},
		{"one outside that is silent", true, list(silent, github, own), github, proxy},
	} {
		rec := new(recorder)
		_, stop := start(t, Options{Log: rec.log, Direct: c.direct, servers: c.servers})
		for _, network := range []string{"udp", "tcp"} {
			name := fmt.Sprintf("%s%d.example", network, i)
			msg := ask(t, uint16(i+1), name+".", dnsmessage.TypeA)
			conn := dial(t, network, c.server)
			var got answer
			if network == "udp" {
				got = exchange(t, conn, msg)
			} else {
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				writeFrame(conn, msg)
				reply, err := readFrame(conn)
				if err != nil {
					t.Fatal(err)
				}
				got = readAnswer(reply)
			}
			if want := netip.AddrFrom4(c.want); !slices.Equal(got.addrs, []netip.Addr{want}) {
				t.Errorf("%s over %s: got %v, want %v", c.name, network, got.addrs, want)
			}
			if q := rec.wait(t, name); q.Server.String() != c.server || !slices.Equal(q.Addrs, got.addrs) {
				t.Errorf("%s over %s: recorded %+v", c.name, network, q)
			}
			conn.Close()
		}
		stop()
	}
}

func TestOwnNames(t *testing.T) {
	file := t.TempDir() + "/resolv.conf"
	if err := os.WriteFile(file, []byte("nameserver 127.0.0.53\nsearch compute.example. Corp.Example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	own := ownNames("IP-10-0-0-4", file, "/missing")
	for name, want := range map[string]bool{
		"localhost": true, "ip-10-0-0-4": true, "IP-10-0-0-4.compute.example": true, "ip-10-0-0-4.corp.example": true,
		"": false, "compute.example": false, "x.compute.example": false, "ip-10-0-0-4.evil.example": false, "x.ip-10-0-0-4.compute.example": false,
	} {
		if own(name) != want {
			t.Errorf("%q: got %v", name, !want)
		}
	}
	if own := ownNames("", file); own("") || own("compute.example") {
		t.Error("a VM without a name owns a name")
	}
}

// The VM's own resolver may look up an alias and its target separately.
func TestAliases(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	targets := map[string]string{
		"www.allowed.example.":  "cdn.other.example.",
		"cdn.other.example.":    "pop.other.example.",
		"bad.allowed.example.":  "listed.example.",
		"secret.other.example.": "secret2.other.example.",
	}
	pc, err := net.ListenPacket("udp", "127.0.0.53:53")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if err := m.Unpack(buf[:n]); err != nil {
				t.Error(err)
				return
			}
			m.Response = true
			name := m.Questions[0].Name.String()
			if to := targets[name]; to != "" {
				m.Answers = append(m.Answers, dnsmessage.Resource{Header: header(name, dnsmessage.TypeCNAME), Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(to)}})
			}
			// This one has nothing to do with the question.
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: header("x.example.", dnsmessage.TypeCNAME), Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("unrelated.example.")}})
			pc.WriteTo(pack(t, m), from)
		}
	}()
	_, stop := start(t, Options{
		Log: func(Query) {}, Strict: true,
		Blocked: func(name string) bool { return !strings.HasSuffix(name, "allowed.example") },
		Alias:   func(name string) bool { return name != "listed.example" },
	})
	defer stop()
	conn := dial(t, "udp", "127.0.0.53:53")
	for i, c := range []struct{ name, want string }{
		{"cdn.other.example.", "NXDOMAIN"}, // nothing led to it yet
		{"www.allowed.example.", "NOERROR"},
		{"cdn.other.example.", "NOERROR"},
		{"pop.other.example.", "NOERROR"},
		{"secret.cdn.other.example.", "NXDOMAIN"},
		{"secret.other.example.", "NXDOMAIN"},
		{"secret2.other.example.", "NXDOMAIN"},
		{"unrelated.example.", "NXDOMAIN"},
		{"bad.allowed.example.", "NOERROR"},
		{"listed.example.", "NXDOMAIN"},
	} {
		if a := exchange(t, conn, ask(t, uint16(i+1), c.name, dnsmessage.TypeA)); a.result != c.want {
			t.Errorf("%d: %s: got %s, want %s", i, c.name, a.result, c.want)
		}
	}
}

// addAddress gives the loopback device another address, under a label.
func addAddress(t *testing.T, label, address string) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(label)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(ifr.SetInet4Addr(net.ParseIP(address).To4()), unix.IoctlIfreq(fd, unix.SIOCSIFADDR, ifr)); err != nil {
		t.Fatal(err)
	}
}
