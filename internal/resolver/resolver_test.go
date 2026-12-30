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

	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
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
	r, err := Start(rec.log)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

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
	d := Dialer()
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
	r, err := Start(rec.log)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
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
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	docker := &batch{family: unix.NFPROTO_IPV4, table: "docker"}
	docker.newTable()
	docker.chain("output", unix.NF_INET_LOCAL_OUT)
	docker.rule("output",
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_SCTP}},
		&expr.Redir{},
	)
	if err := docker.send(conn); err != nil {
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
	r, err := Start(rec.log)
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range eachPort(t, "during") {
		rec.wait(t, name)
		// The agent's own lookups must not leave traces either.
		if i < 100 {
			conn, err := Dialer().Resolver.Dial(t.Context(), "udp", "127.0.0.53:53")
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
	r.Close()
	eachPort(t, "after")
	if n := len(rec.all()); n != 400 {
		t.Errorf("recorded %d queries", n)
	}
}

// If the agent is killed, lookups must work without it.
func TestResolverKilled(t *testing.T) {
	if os.Getenv("CI_GUARD_TEST_VICTIM") != "" {
		if _, err := Start(func(q Query) { fmt.Println("recorded", q.Name) }); err != nil {
			t.Fatal(err)
		}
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
	if err := Forget(); err != nil {
		t.Fatal(err)
	}
	eachPort(t, "after")
}
