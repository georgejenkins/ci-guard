package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/netfilter"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

// secret stands for something that a build tries to send out, or that a
// program sends to a host that may have it.
const secret = "plantedSecret123"

func testPolicy(mode policy.Mode) *policy.Effective {
	get, paths := []string{"GET", "HEAD"}, []string{"/repos/example-org/*"}
	return &policy.Effective{
		Mode: mode, DNS: []string{"open.example", "*.wild.example", "rebind.example", "metadata.example"},
		HTTPS:     []policy.HTTPSRule{{Host: "api.example", Methods: &get, Paths: &paths}},
		Blocklist: []string{"blocked.wild.example"},
	}
}

// running is a gateway in this process, and the events it sent.
type running struct {
	stop      func() error
	done      chan error
	authority *Authority
	socket    string
	conn      net.Conn
	lines     *bufio.Scanner
	syncs     int
}

func startGateway(t *testing.T, c *Config) *running {
	t.Helper()
	r := &running{socket: filepath.Join(t.TempDir(), "s")}
	if c.enforce() || c.Policy.TLSVisibility != policy.VisibilityOff {
		var err error
		if c.Authority, err = NewAuthority(c); err != nil {
			t.Fatal(err)
		}
		r.authority = c.Authority
	}
	l, err := net.Listen("unix", r.socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- Run(ctx, c, l, func() { close(ready) }, os.Stderr) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	r.done = done
	r.stop = func() error { cancel(); return <-done }
	r.connect(t)
	return r
}

func (r *running) connect(t *testing.T) {
	t.Helper()
	var err error
	if r.conn, err = net.Dial("unix", r.socket); err != nil {
		t.Fatal(err)
	}
	r.lines = bufio.NewScanner(r.conn)
	r.lines.Buffer(nil, 1<<20)
}

// events returns what happened since the last call.
func (r *running) events(t *testing.T) (list []Event) {
	t.Helper()
	time.Sleep(50 * time.Millisecond)
	r.syncs++
	id := fmt.Sprint("sync-", r.syncs)
	fmt.Fprintln(r.conn, id)
	r.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	for r.lines.Scan() {
		var e Event
		if err := json.Unmarshal(r.lines.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		if e.Sync == id {
			return list
		}
		if strings.Contains(r.lines.Text(), secret) {
			t.Errorf("an event has a secret: %s", r.lines.Text())
		}
		list = append(list, e)
	}
	t.Fatal("the gateway sent nothing more")
	return nil
}

// client is a program that trusts both the internet's authority and the
// gateway's.
func (w *world) client(r *running, h2 bool, change func(*tls.Config)) *http.Client {
	roots := w.roots.Clone()
	if r != nil && r.authority != nil {
		roots.AppendCertsFromPEM([]byte(r.authority.Certificate))
	}
	c := &tls.Config{RootCAs: roots}
	if change != nil {
		change(c)
	}
	tr := &http.Transport{TLSClientConfig: c, ForceAttemptHTTP2: h2, DisableCompression: true}
	return &http.Client{Timeout: 10 * time.Second, Transport: tr}
}

func get(t *testing.T, c *http.Client, method, url string, change func(*http.Request)) (*http.Response, string, error) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	if change != nil {
		change(req)
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	return res, string(body), err
}

func TestEnforce(t *testing.T) {
	w := newWorld(t)
	if w == nil {
		return
	}
	// Before the gateway starts, a build can reach everything.
	if got := attempt("tcp", evilAddress+":22", "x"); got != `got "220 evil\n"` {
		t.Fatalf("the test network doesn't work: %s", got)
	}
	r := startGateway(t, &Config{Policy: testPolicy(policy.ModeEnforce)})
	defer r.stop()
	r.events(t)
	w.internet.seen()

	t.Run("allowed", func(t *testing.T) { testAllowed(t, w, r) })
	t.Run("requests", func(t *testing.T) { testRequests(t, w, r) })
	t.Run("evasion", func(t *testing.T) { testEvasion(t, w, r) })
	t.Run("raw packets", func(t *testing.T) { testRawPackets(t, w, r) })
	t.Run("other machines", func(t *testing.T) { testOtherMachines(t, w, r) })
}

func testAllowed(t *testing.T, w *world, r *running) {
	for _, h2 := range []bool{false, true} {
		c := w.client(r, h2, nil)
		want := map[bool]string{false: "HTTP/1.1", true: "HTTP/2.0"}[h2]

		// An allowed host isn't decrypted: the certificate is its own.
		res, body, err := get(t, c, "POST", "https://open.example/any/path?q="+secret, nil)
		if err != nil {
			t.Fatal(err)
		}
		var e echo
		json.Unmarshal([]byte(body), &e)
		if issuer := res.TLS.PeerCertificates[0].Issuer.CommonName; issuer != "internet" || e.Protocol != want || e.Method != "POST" {
			t.Errorf("open host: certificate from %s, %+v", issuer, e)
		}

		// A host with limits is.
		res, body, err = get(t, c, "GET", "https://api.example/repos/example-org/a%20b?token="+secret+"&;x", func(r *http.Request) {
			r.Header.Set("X-Forwarded-For", "1.2.3.4")
			r.Header["User-Agent"] = nil
		})
		if err != nil {
			t.Fatal(err)
		}
		e = echo{}
		json.Unmarshal([]byte(body), &e)
		if issuer := res.TLS.PeerCertificates[0].Issuer.CommonName; !strings.Contains(issuer, "ci-guard") || res.Proto != want {
			t.Errorf("limited host: certificate from %s, %s", issuer, res.Proto)
		}
		if e.URI != "/repos/example-org/a%20b?token="+secret+"&;x" || e.Host != "api.example" || e.Header.Get("Authorization") != "Bearer "+secret ||
			e.Header.Get("X-Forwarded-For") != "1.2.3.4" || e.Header.Get("User-Agent") != "" || e.Header.Get("Accept-Encoding") != "" {
			t.Errorf("the request was changed: %+v", e)
		}
		if res.Header.Get("Alt-Svc") != "" {
			t.Error("the answer points at HTTP/3")
		}
	}
	c := w.client(r, true, nil)
	for _, url := range []string{"https://open.example/large", "https://api.example/repos/example-org/large", "http://open.example/large"} {
		start := time.Now()
		_, body, err := get(t, c, "GET", url, nil)
		if err != nil || len(body) != 32<<20 {
			t.Errorf("%s: %d bytes, %v", url, len(body), err)
		}
		t.Logf("%s: 32 MiB in %s", url, time.Since(start).Round(time.Millisecond))
	}

	// Parts of an answer arrive as soon as they are sent.
	req, _ := http.NewRequest("GET", "https://api.example/repos/example-org/slow", nil)
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	start := time.Now()
	if line, _ := bufio.NewReader(res.Body).ReadString('\n'); line != "part 0\n" || time.Since(start) > 150*time.Millisecond {
		t.Errorf("got %q after %s", line, time.Since(start))
	}

	// So do other protocols that begin as HTTP.
	conn, err := tls.Dial("tcp", "api.example:443", w.client(r, false, nil).Transport.(*http.Transport).TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET /repos/example-org/socket HTTP/1.1\r\nHost: api.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	if res, err := http.ReadResponse(br, nil); err != nil || res.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", res, err)
	}
	io.WriteString(conn, "hello\n")
	if line, _ := br.ReadString('\n'); line != "hello\n" {
		t.Errorf("after the upgrade: got %q", line)
	}

	var hosts []string
	for _, e := range r.events(t) {
		if e.Request != nil {
			if e.Request.Blocked || e.Request.Reason != "" || !e.Request.Client.IsValid() {
				t.Errorf("got %+v", e.Request)
			}
			hosts = append(hosts, strings.TrimSpace(e.Request.Host+" "+e.Request.Method+" "+e.Request.Path))
		}
	}
	for _, want := range []string{"open.example", "api.example GET /repos/example-org/a b", "open.example GET /large"} {
		if !slices.Contains(hosts, want) {
			t.Errorf("%q was not recorded: %q", want, hosts)
		}
	}
	for _, line := range w.internet.seen() {
		if !strings.HasPrefix(line, "dns ") {
			t.Errorf("reached %s", line)
		}
	}
}

func testRequests(t *testing.T, w *world, r *running) {
	for _, tt := range []struct {
		name, method, url, host string
		sni                     string
		code                    int // 0 means that the connection fails
		reason                  string
	}{
		{"other path", "GET", "https://api.example/repos/evil/x?" + secret, "", "", 403, "method and path"},
		{"other method", "POST", "https://api.example/repos/example-org/x", "", "", 403, "method and path"},
		{"dots", "GET", "https://api.example/repos/example-org/%2e%2e/evil", "", "", 403, ". or .."},
		{"double encoding", "GET", "https://api.example/repos/example-org/%252e%252e/evil", "", "", 403, "encoded twice"},
		{"another Host", "GET", "https://api.example/repos/example-org/x", "evil.example", "", 421, "another host"},
		{"an allowed Host", "GET", "https://api.example/repos/example-org/x", "open.example", "", 421, "another host"},
		{"another port in Host", "GET", "https://api.example/repos/example-org/x", "api.example:8443", "", 403, "another port"},
		{"another server name", "GET", "https://open.example/", "open.example", "evil.example", 0, "doesn't list"},
		{"unknown host over HTTP", "GET", "http://open.example/", "evil.example", "", 403, "doesn't list"},
		{"blocklist over HTTP", "GET", "http://open.example/", "blocked.wild.example", "", 403, "blocklist"},
		{"blocklist", "GET", "https://open.example/", "", "blocked.wild.example", 0, "blocklist"},
		{"limited host over HTTP", "POST", "http://api.example/repos/example-org/x", "", "", 403, "method and path"},
		{"address of the VM", "GET", "http://rebind.example/", "", "", 502, "address isn't allowed"},
	} {
		for _, h2 := range []bool{false, true} {
			c := w.client(r, h2, func(c *tls.Config) { c.ServerName = tt.sni })
			// The name in the URL only decides where the program connects to.
			c.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				_, port, _ := net.SplitHostPort(address)
				return new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(siteAddress, port))
			}
			res, body, err := get(t, c, tt.method, tt.url, func(r *http.Request) {
				if tt.host != "" {
					r.Host = tt.host
				}
			})
			code := 0
			if err == nil {
				code = res.StatusCode
			}
			if code != tt.code {
				t.Errorf("%s: got %d %v %s", tt.name, code, err, body)
			}
			var found *Request
			for _, e := range r.events(t) {
				if e.Request != nil && e.Request.Reason != "" {
					found = e.Request
				}
			}
			if found == nil || !strings.Contains(found.Reason, tt.reason) || found.Blocked == (code == 502) {
				t.Errorf("%s: recorded %+v", tt.name, found)
			}
		}
	}

	// Each request on a connection is checked, however it names its host.
	conn, err := net.Dial("tcp", siteAddress+":80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	for i, tt := range []struct {
		line, host string
		code       int
	}{
		{"GET /", "open.example", 200},
		{"GET /", "evil.example", 403},
		{"GET http://evil.example/", "open.example", 403},
		{"GET http://open.example/", "evil.example", 200}, // the first one counts, and is what the server gets
		{"OPTIONS *", "api.example", 403},
		{"CONNECT evil.example:443", "open.example", 403},
	} {
		fmt.Fprintf(conn, "%s HTTP/1.1\r\nHost: %s\r\n\r\n", tt.line, tt.host)
		res, err := http.ReadResponse(br, &http.Request{Method: strings.Fields(tt.line)[0]})
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, _ := io.ReadAll(res.Body)
		var e echo
		json.Unmarshal(body, &e)
		if res.StatusCode != tt.code || (tt.code == 200 && e.Host != "open.example") {
			t.Errorf("%s with Host %s: got %d %+v", tt.line, tt.host, res.StatusCode, e)
		}
	}
	for _, line := range w.internet.seen() {
		if !strings.HasPrefix(line, "dns ") || strings.Contains(line, "evil") {
			t.Errorf("reached %s", line)
		}
	}
	r.events(t)
}

func testEvasion(t *testing.T, w *world, r *running) {
	targets := []string{evilAddress}
	if hasIPv6() {
		targets = append(targets, evilAddress6)
	}
	for _, target := range targets {
		for _, port := range []string{"22", "53", "80", "443", "853", "8443"} {
			for _, network := range []string{"tcp", "udp"} {
				if got := attempt(network, net.JoinHostPort(target, port), secret); strings.Contains(got, "evil") {
					t.Errorf("%s %s port %s: %s", network, target, port, got)
				}
			}
		}
		// TLS on every port, with and without a name.
		for _, name := range []string{"", "evil.example", "open.example"} {
			for _, port := range []string{"53", "80", "443", "853"} {
				c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", net.JoinHostPort(target, port), &tls.Config{ServerName: name, InsecureSkipVerify: true})
				if err != nil {
					continue
				}
				// An allowed name leads to its own server, whatever address the
				// program used.
				if name != "open.example" || port != "443" || c.ConnectionState().PeerCertificates[0].DNSNames[0] != "open.example" {
					t.Errorf("TLS to %s port %s as %q worked", target, port, name)
				}
				c.Close()
			}
		}
	}
	// Names that a build makes up carry data to whoever runs their servers.
	for _, server := range []string{dnsAddress, evilAddress} {
		res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, server+":53")
		}}
		if a, err := res.LookupHost(t.Context(), "data.evil.example"); err == nil {
			t.Errorf("looked up %v", a)
		}
		if a, err := res.LookupHost(t.Context(), "a.wild.example"); err != nil || a[0] != siteAddress {
			t.Errorf("an allowed name through %s: %v %v", server, a, err)
		}
	}
	for _, line := range w.internet.seen() {
		if !strings.HasPrefix(line, "dns ") || strings.Contains(line, "evil") {
			t.Errorf("reached %s", line)
		}
	}
	packets, requests, lookups := make(map[string]bool), 0, 0
	for _, e := range r.events(t) {
		switch {
		case e.Packet != nil:
			if e.Packet.UID != os.Getuid() {
				t.Errorf("sent by user %d", e.Packet.UID)
			}
			packets[e.Packet.Protocol+" "+e.Packet.Server.String()] = true
		case e.Request != nil && e.Request.Blocked:
			requests++
		case e.Lookup != nil && e.Lookup.Blocked:
			lookups++
		}
	}
	for _, target := range targets {
		for _, want := range []string{"tcp 22", "tcp 853", "tcp 8443", "udp 22", "udp 80", "udp 443", "udp 853", "udp 8443"} {
			protocol, port, _ := strings.Cut(want, " ")
			if !packets[protocol+" "+net.JoinHostPort(target, port)] {
				t.Errorf("no record of %s to %s", want, target)
			}
		}
	}
	if requests == 0 || lookups == 0 {
		t.Errorf("recorded %d blocked requests and %d blocked lookups", requests, lookups)
	}
}

func testRawPackets(t *testing.T, w *world, r *running) {
	to := &unix.SockaddrInet4{Addr: netip.MustParseAddr(evilAddress).As4()}
	for _, protocol := range []int{unix.IPPROTO_ICMP, unix.IPPROTO_UDP, 253} {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, protocol)
		if err != nil {
			t.Fatal(err)
		}
		data := append([]byte{8, 0, 0, 0, 0, 1, 0, 1}, secret...)
		if protocol == unix.IPPROTO_UDP {
			data = append([]byte{0x9c, 0x40, 0, 22, 0, byte(8 + len(secret)), 0, 0}, secret...)
		}
		err = unix.Sendto(fd, data, 0, to)
		unix.Close(fd)
		if err != nil && !errors.Is(err, unix.EPERM) {
			t.Errorf("protocol %d: %v", protocol, err)
		}
	}
	if seen := w.internet.seen(); len(seen) != 0 {
		t.Errorf("reached %q", seen)
	}
	var protocols []string
	for _, e := range r.events(t) {
		if e.Packet != nil {
			protocols = append(protocols, e.Packet.Protocol)
		}
	}
	if !slices.Equal(protocols, []string{"icmp", "udp", "protocol 253"}) {
		t.Errorf("recorded %q", protocols)
	}
}

func testOtherMachines(t *testing.T, w *world, r *running) {
	// A container that the policy says nothing about has no network.
	for _, network := range []string{"tcp", "udp"} {
		for _, port := range []string{"22", "53", "80", "443"} {
			if got := w.container.do(t, "dial %s %s:%s x", network, evilAddress, port); strings.Contains(got, "evil") {
				t.Errorf("a container reached %s port %s: %s", network, port, got)
			}
		}
	}
	// Nobody can connect to the VM and get answers that way.
	l, err := net.Listen("tcp", ":7000")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, secret)
			c.Close()
		}
	}()
	for _, h := range []*helper{w.internet, w.container} {
		for _, address := range []string{vmAddress, containerSide} {
			if got := h.do(t, "dial tcp %s:7000 x", address); strings.Contains(got, secret) {
				t.Errorf("the VM answered: %s", got)
			}
		}
	}
	if got := attempt("tcp", "127.0.0.1:7000", "x"); !strings.Contains(got, secret) {
		t.Errorf("services on the VM itself don't work: %s", got)
	}
	if got := attempt("tcp", vmAddress+":7000", "x"); !strings.Contains(got, secret) {
		t.Errorf("services at the VM's own address don't work: %s", got)
	}
	for _, line := range w.internet.seen() {
		t.Errorf("reached %s", line)
	}
	r.events(t)
}

// The image builder has its own network, which leads only to the gateway.
func TestContainers(t *testing.T) {
	w := newWorld(t)
	if w == nil {
		return
	}
	// Two networks as Docker makes them, with three containers.
	containers := make(map[string]*helper)
	for i, address := range []string{"10.20.0.2", "10.20.0.3", "10.20.1.2"} {
		h := startHelper(t, "container")
		network, side := address[:strings.LastIndex(address, ".")], fmt.Sprintf("veth%d", i)
		if !strings.HasSuffix(address, ".3") {
			ip(t, "link add br-%s type bridge", network)
			ip(t, "address add %s.1/24 dev br-%s", network, network)
			ip(t, "link set br-%s up", network)
		}
		ip(t, "link add %s type veth peer name eth0 netns %d", side, h.cmd.Process.Pid)
		ip(t, "link set %s master br-%s up", side, network)
		if a := h.do(t, "net %s/24 %s.1", address, network); a != "ok" {
			t.Fatal(a)
		}
		if a := h.do(t, "listen %s:80", address); a != "ok" {
			t.Fatal(a)
		}
		containers[address] = h
	}
	r := startGateway(t, &Config{Policy: testPolicy(policy.ModeEnforce), Interface: "ci0", Containers: true})
	defer r.stop()
	c := containers["10.20.0.2"]
	file := filepath.Join(t.TempDir(), "roots.pem")
	internet, _ := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	os.WriteFile(file, append(internet, r.authority.Certificate...), 0o600)
	for url, want := range map[string]string{
		"https://open.example/": "200 OK", "https://api.example/repos/example-org/x": "200 OK", "https://api.example/repos/evil/x": "403 Forbidden",
		"https://intranet.wild.example/": "200 OK",
	} {
		if got := c.do(t, "https %s %s", url, file); got != want {
			t.Errorf("%s: %s", url, got)
		}
	}

	// Containers, and services on this VM, can reach each other.
	l, err := net.Listen("tcp", "10.20.0.1:8000")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "hello from the VM")
			c.Close()
		}
	}()
	for address, want := range map[string]string{"10.20.0.3:80": "220 evil", "10.20.1.2:80": "220 evil", "10.20.0.1:8000": "hello from the VM"} {
		if got := c.do(t, "dial tcp %s x", address); !strings.Contains(got, want) {
			t.Errorf("container to %s: %s", address, got)
		}
	}
	if got := attempt("tcp", "10.20.0.2:80", "x"); !strings.Contains(got, "220 evil") {
		t.Errorf("VM to container: %s", got)
	}

	// A DNS server on this VM is no way around the resolver.
	server, err := net.ListenPacket("udp", "10.20.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	c.do(t, "dial udp 10.20.0.1:53 %s", secret)
	server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _, _ := server.ReadFrom(make([]byte, 100)); n > 0 {
		t.Error("a query reached the VM's own DNS server")
	}

	// A container can't stand in for a server that the gateway asks.
	marked := net.Dialer{Timeout: time.Second, Control: netfilter.SetMark}
	if conn, err := marked.Dial("tcp", "10.20.0.2:80"); err == nil {
		conn.Close()
		t.Error("the gateway's own traffic reached a container")
	}

	// Nor can it forge an answer from one.
	for name, h := range map[string]*helper{"container": c, "build": w.container} {
		conn, err := marked.Dial("udp", dnsAddress+":53")
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(conn, "?") // the kernel expects an answer now
		if a := h.do(t, "forge %s:53 %s forged", dnsAddress, conn.LocalAddr()); a != "ok" {
			t.Errorf("%s: %s", name, a)
		}
		conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 10)
		if n, _ := conn.Read(buf); n > 0 {
			t.Errorf("a %s forged an answer: %q", name, buf[:n])
		}
		conn.Close()
	}

	// Nothing gets out, not even with the mark of the gateway's own traffic.
	for _, address := range []string{evilAddress, evilPrivate} {
		for _, port := range []string{"22", "53", "80", "443", "8443"} {
			for _, network := range []string{"tcp", "udp"} {
				for _, how := range []string{"dial", "marked"} {
					if got := c.do(t, "%s %s %s:%s %s", how, network, address, port, secret); strings.Contains(got, "evil") {
						t.Errorf("%s: reached %s %s port %s: %s", how, address, network, port, got)
					}
				}
			}
		}
	}
	for _, line := range w.internet.seen() {
		if !strings.HasPrefix(line, "dns ") || strings.Contains(line, "evil") {
			t.Errorf("reached %s", line)
		}
	}
	if start := time.Now(); c.do(t, "dial tcp %s:22 %s", evilAddress, secret) != "no connection" || time.Since(start) > time.Second/4 {
		t.Errorf("a refused connection took %s", time.Since(start))
	}
}

func TestInterface(t *testing.T) {
	w := newWorld(t)
	if w == nil {
		return
	}
	r := startGateway(t, &Config{Policy: testPolicy(policy.ModeEnforce), Interface: "ci0"})
	defer r.stop()
	file := filepath.Join(t.TempDir(), "roots.pem")
	internet, _ := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	os.WriteFile(file, append(internet, r.authority.Certificate...), 0o600)
	for url, want := range map[string]string{
		"https://open.example/": "200 OK", "https://api.example/repos/example-org/x": "200 OK", "https://api.example/repos/evil/x": "403 Forbidden",
	} {
		if got := w.container.do(t, "https %s %s", url, file); got != want {
			t.Errorf("%s: %s", url, got)
		}
	}
	if got := w.container.do(t, "https https://evil.example/ %s", file); !strings.Contains(got, "no such host") {
		t.Errorf("evil.example: %s", got)
	}
	for _, port := range []string{"22", "53", "80", "443", "8443"} {
		for _, network := range []string{"tcp", "udp"} {
			if got := w.container.do(t, "dial %s %s:%s %s", network, evilAddress, port, secret); strings.Contains(got, "evil") {
				t.Errorf("reached %s port %s: %s", network, port, got)
			}
		}
	}
	for _, line := range w.internet.seen() {
		if !strings.HasPrefix(line, "dns ") || strings.Contains(line, "evil") {
			t.Errorf("reached %s", line)
		}
	}
	// Whatever is refused fails at once, on the internet and on the VM itself.
	for _, address := range []string{evilAddress, containerSide} {
		start := time.Now()
		if got := w.container.do(t, "dial tcp %s:22 %s", address, secret); got != "no connection" || time.Since(start) > time.Second {
			t.Errorf("%s port 22: %s after %s", address, got, time.Since(start))
		}
	}
	found := false
	refused := make(map[string]bool)
	for _, e := range r.events(t) {
		found = found || (e.Request != nil && e.Request.Client.Addr().String() == containerIP)
		if e.Packet != nil {
			refused[e.Packet.Server.String()] = true
			if e.Packet.Server.Addr().String() == containerIP {
				t.Errorf("an answer to the container was refused: %v", e.Packet)
			}
		}
	}
	if !found {
		t.Error("the container's requests weren't recorded with its address")
	}
	if !refused[evilAddress+":22"] || !refused[containerSide+":22"] {
		t.Errorf("refused packets: %v", refused)
	}
}

func TestMonitorWithBlocklist(t *testing.T) {
	w := newWorld(t)
	if w == nil {
		return
	}
	r := startGateway(t, &Config{Policy: testPolicy(policy.ModeMonitor)})
	c := w.client(nil, true, nil)
	// Everything works as it would without the gateway.
	for _, url := range []string{"https://open.example/x", "https://api.example/repos/evil/x", "http://unlisted.example/"} {
		res, _, err := get(t, c, "POST", url, nil)
		if err != nil || res.StatusCode != 200 {
			t.Errorf("%s: %v", url, err)
		} else if res.TLS != nil && res.TLS.PeerCertificates[0].Issuer.CommonName != "internet" {
			t.Errorf("%s was decrypted", url)
		}
	}
	w.internet.seen()
	for _, port := range []string{"22", "80", "443", "8443"} {
		if got := attempt("tcp", evilAddress+":"+port, "not HTTP"); got != `got "220 evil\n"` {
			t.Errorf("port %s: %s", port, got)
		}
		if got := w.container.do(t, "dial tcp %s:%s x", evilAddress, port); !strings.Contains(got, "evil") {
			t.Errorf("port %s from a container: %s", port, got)
		}
	}
	// Even a server that speaks first gets a silent program's connection.
	conn, err := net.Dial("tcp", evilAddress+":443")
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * sniffTimeout))
	if line, err := bufio.NewReader(conn).ReadString('\n'); line != "220 evil\n" {
		t.Errorf("a server that speaks first: %q %v", line, err)
	}
	conn.Close()
	w.internet.seen()

	// Only the blocklist blocks.
	if a, err := net.DefaultResolver.LookupHost(t.Context(), "blocked.wild.example"); err == nil {
		t.Errorf("looked up %v", a)
	}
	toEvil := func(c *http.Client) *http.Client {
		c.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(address)
			return new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(evilAddress, port))
		}
		return c
	}
	if _, _, err := get(t, toEvil(w.client(nil, true, nil)), "GET", "https://blocked.wild.example/", nil); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Errorf("blocked host: %v", err)
	}
	if res, body, err := get(t, toEvil(w.client(nil, true, nil)), "GET", "http://blocked.wild.example/", nil); err != nil || res.StatusCode != 403 || !strings.Contains(body, "blocklist") {
		t.Errorf("blocked host over HTTP: %v %s", err, body)
	}
	if seen := w.internet.seen(); len(seen) != 0 {
		t.Errorf("reached %q", seen)
	}
	blocked := 0
	for _, e := range r.events(t) {
		if e.Request != nil && e.Request.Blocked && e.Request.Host == "blocked.wild.example" {
			blocked++
		}
	}
	if blocked != 2 {
		t.Errorf("recorded %d blocked requests", blocked)
	}
	// Afterwards, nothing of it is left.
	if err := r.stop(); err != nil {
		t.Error(err)
	}
	if _, err := net.DefaultResolver.LookupHost(t.Context(), "blocked.wild.example"); err != nil {
		t.Errorf("after the gateway stopped: %v", err)
	}
}

// victim is a gateway that a test kills.
func victim() {
	c := new(Config)
	if err := json.Unmarshal([]byte(os.Getenv("CI_GUARD_TEST_CONFIG")), c); err != nil {
		fatal(err)
	}
	l, err := net.Listen("unix", "")
	if err != nil {
		fatal(err)
	}
	fatal(Run(context.Background(), c, l, func() { fmt.Println("ready") }, os.Stderr))
}

// In enforce mode the network stays closed without the gateway, and in monitor
// mode open.
func TestKilled(t *testing.T) {
	w := newWorld(t)
	if w == nil {
		return
	}
	for _, mode := range []policy.Mode{policy.ModeMonitor, policy.ModeEnforce} {
		c := &Config{Policy: testPolicy(mode)}
		authority, err := NewAuthority(c)
		if err != nil {
			t.Fatal(err)
		}
		c.Authority = authority
		data, _ := json.Marshal(c)
		run := func() *exec.Cmd {
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), roleEnv+"=gateway", "CI_GUARD_TEST_CONFIG="+string(data))
			cmd.Stderr = os.Stderr
			out, _ := cmd.StdoutPipe()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
			if line, err := bufio.NewReader(out).ReadString('\n'); line != "ready\n" {
				t.Fatalf("%s: got %q %v", mode, line, err)
			}
			return cmd
		}
		works := func() bool {
			client := w.client(&running{authority: authority}, true, nil)
			_, _, err := get(t, client, "GET", "https://api.example/repos/example-org/x", nil)
			return err == nil
		}
		evil := func() bool { return strings.Contains(attempt("tcp", evilAddress+":22", "x"), "evil") }

		first := run()
		if !works() || evil() != (mode == policy.ModeMonitor) {
			t.Errorf("%s: wrong from the start", mode)
		}
		first.Process.Kill()
		first.Wait()
		if open := mode == policy.ModeMonitor; works() != open || evil() != open {
			t.Errorf("%s: after the kill, the network isn't as it should be", mode)
		}
		second := run()
		if !works() || evil() != (mode == policy.ModeMonitor) {
			t.Errorf("%s: wrong after a restart", mode)
		}
		second.Process.Kill()
		second.Wait()
	}
}

// The network closes if nothing watches the job any more, and what is left is
// enough for the runner to say that the job failed.
func TestQuiet(t *testing.T) {
	w := newWorld(t)
	if w == nil {
		return
	}
	const tick = 100 * time.Millisecond
	c := &Config{Policy: testPolicy(policy.ModeEnforce), tick: tick}
	r := startGateway(t, c)
	for range 3 * maxQuiet {
		fmt.Fprintln(r.conn, Alive)
		time.Sleep(tick)
	}
	select {
	case err := <-r.done:
		t.Fatalf("stopped too early: %v", err)
	default:
	}
	for _, e := range r.events(t) {
		if e.Sync != "" {
			t.Errorf("answered %q", e.Sync)
		}
	}
	select {
	case err := <-r.done:
		if !errors.Is(err, ErrQuiet) {
			t.Fatal(err)
		}
	case <-time.After(20 * maxQuiet * tick):
		t.Fatal("goes on without the agent")
	}

	closed := c.Closed()
	for host, want := range map[string]policy.Access{
		"api.example": policy.Denied, "open.example": policy.Denied, "blocked.wild.example": policy.Denied,
		"api.github.com": policy.Limited, "x.actions.githubusercontent.com": policy.Open,
	} {
		if got := closed.Policy.Access(host); got != want {
			t.Errorf("%s: got %v, want %v", host, got, want)
		}
	}
	closed.Authority = c.Authority
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- Run(ctx, closed, l, func() { close(ready) }, os.Stderr) }()
	<-ready
	client := w.client(&running{authority: c.Authority}, true, nil)
	if _, _, err := get(t, client, "GET", "https://api.example/repos/example-org/x", nil); err == nil {
		t.Error("the closed network lets the job reach what its policy allowed")
	}
	time.Sleep(3 * maxQuiet * tick)
	select {
	case err := <-done:
		t.Errorf("the closed gateway stopped: %v", err)
	default:
	}
	cancel()
	<-done
}

// The agent can close the network at once.
func TestClose(t *testing.T) {
	if newWorld(t) == nil {
		return
	}
	r := startGateway(t, &Config{Policy: testPolicy(policy.ModeEnforce)})
	fmt.Fprintln(r.conn, Close)
	select {
	case err := <-r.done:
		if !errors.Is(err, ErrStopped) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Error("goes on")
	}
}

// Nothing closes the network in monitor mode.
func TestCloseInMonitorMode(t *testing.T) {
	if newWorld(t) == nil {
		return
	}
	r := startGateway(t, &Config{Policy: testPolicy(policy.ModeMonitor)})
	fmt.Fprintln(r.conn, Close)
	select {
	case err := <-r.done:
		t.Fatal(err)
	case <-time.After(500 * time.Millisecond):
	}
}

func TestAuthority(t *testing.T) {
	a, err := NewAuthority(&Config{Policy: testPolicy(policy.ModeEnforce)})
	if err != nil {
		t.Fatal(err)
	}
	s, err := newSigner(a)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(a.Certificate))
	for host, valid := range map[string]bool{"api.example": true, "open.example": false, "github.com": true, "example.com": false} {
		c, err := s.certificate(host)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots}); (err == nil) != valid {
			t.Errorf("a certificate for %s: %v", host, err)
		}
	}
}

func TestReachable(t *testing.T) {
	for address, want := range map[string]bool{
		"93.184.215.14": true, "10.1.2.3": true, "2606:2800::1": true,
		"127.0.0.1": false, "127.8.8.8": false, "0.0.0.0": false, "169.254.169.254": false, "168.63.129.16": false, "224.0.0.1": false,
		"::1": false, "::": false, "fe80::1": false, "ff02::1": false, "::ffff:127.0.0.1": false, "::ffff:169.254.169.254": false,
	} {
		if reachable(netip.MustParseAddr(address)) != want {
			t.Errorf("%s: want %v", address, want)
		}
	}
}
