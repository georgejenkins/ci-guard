package gateway

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/netfilter"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/resolver"
)

// ownGroup returns the control group of this process.
func ownGroup(t *testing.T) uint64 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	group, err := netfilter.Owner(addrPort(c.LocalAddr()), addrPort(c.RemoteAddr()))
	if err != nil {
		t.Fatal(err)
	}
	return group
}

// requests describes the requests and connections that a gateway recorded.
func (r *running) requests(t *testing.T) (list []string) {
	t.Helper()
	for _, e := range r.events(t) {
		q := e.Request
		if q == nil {
			continue
		}
		s := q.Host
		if q.Method != "" {
			s = q.Method + " " + s + q.Path
		}
		for _, why := range []string{q.Reason, q.Unread} {
			if why != "" {
				s += ": " + why
			}
		}
		if q.Blocked {
			s = "blocked " + s
		}
		list = append(list, s)
	}
	return list
}

func readPolicy(v policy.TLSVisibility) *policy.Effective {
	p := testPolicy(policy.ModeMonitor)
	p.TLSVisibility = v
	return p
}

func TestRead(t *testing.T) {
	w := newWorld(t)
	if w == nil {
		return
	}
	r := startGateway(t, &Config{Policy: readPolicy(policy.VisibilityAll), Cgroup: ownGroup(t)})
	defer r.stop()
	expect := func(t *testing.T, want ...string) {
		t.Helper()
		if got := r.requests(t); !slices.Equal(got, want) {
			t.Errorf("recorded %q, want %q", got, want)
		}
	}

	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprint("requests arrive as they are, HTTP/2 ", h2), func(t *testing.T) {
			c := w.client(r, h2, nil)
			for _, url := range []string{"https://api.example/repos/example-org/x", "https://unlisted.example/upload/a%20b"} {
				res, body, err := get(t, c, "POST", url+"?token="+secret, func(q *http.Request) {
					q.Header.Set("X-Forwarded-For", "192.0.2.1")
					q.Body = io.NopCloser(strings.NewReader(secret))
				})
				if err != nil {
					t.Fatal(err)
				}
				var e echo
				if err := json.Unmarshal([]byte(body), &e); err != nil {
					t.Fatal(err)
				}
				proto := "HTTP/1.1"
				if h2 {
					proto = "HTTP/2.0"
				}
				if e.Protocol != proto || res.Proto != proto || e.Method != "POST" || !strings.HasSuffix(url+"?token="+secret, e.Host+e.URI) || e.Body != secret ||
					e.Header.Get("Authorization") != "Bearer "+secret || e.Header.Get("X-Forwarded-For") != "192.0.2.1" || len(e.Header.Values("Via")) != 0 {
					t.Errorf("the server got %+v", e)
				}
				if res.Header.Get("Alt-Svc") == "" || res.TLS.PeerCertificates[0].Issuer.CommonName != "ci-guard, for this job only" {
					t.Errorf("the program got %v from %v", res.Header, res.TLS.PeerCertificates[0].Issuer)
				}
			}
			// The same connection again.
			if _, _, err := get(t, c, "GET", "https://api.example/second", nil); err != nil {
				t.Error(err)
			}
			expect(t, "POST api.example/repos/example-org/x", "POST unlisted.example/upload/a b", "GET api.example/second")
		})
	}

	t.Run("without encryption", func(t *testing.T) {
		if _, _, err := get(t, w.client(r, false, nil), "GET", "http://unlisted.example/a?token="+secret, nil); err != nil {
			t.Error(err)
		}
		expect(t, "GET unlisted.example/a")
	})

	t.Run("large, slow and two-way", func(t *testing.T) {
		c := w.client(r, true, nil)
		if _, body, err := get(t, c, "GET", "https://unlisted.example/large", nil); err != nil || len(body) != 32<<20 {
			t.Errorf("got %d bytes: %v", len(body), err)
		}
		if _, body, err := get(t, c, "GET", "https://unlisted.example/slow", nil); err != nil || body != "part 0\npart 1\npart 2\n" {
			t.Errorf("got %q: %v", body, err)
		}
		conn, err := tls.Dial("tcp", "unlisted.example:443", w.client(r, false, nil).Transport.(*http.Transport).TLSClientConfig)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprint(conn, "GET /socket HTTP/1.1\r\nHost: unlisted.example\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		br := bufio.NewReader(conn)
		if res, err := http.ReadResponse(br, nil); err != nil || res.StatusCode != 101 {
			t.Fatalf("got %v, %v", res, err)
		}
		fmt.Fprintln(conn, secret)
		if line, err := br.ReadString('\n'); line != secret+"\n" {
			t.Errorf("got %q, %v", line, err)
		}
		expect(t, "GET unlisted.example/large", "GET unlisted.example/slow", "GET unlisted.example/socket")
	})

	t.Run("hosts under dns stay encrypted", func(t *testing.T) {
		if _, _, err := get(t, w.client(nil, true, nil), "GET", "https://open.example/a", nil); err != nil {
			t.Error(err)
		}
		expect(t, "open.example")
	})

	t.Run("the blocklist still blocks", func(t *testing.T) {
		config := &tls.Config{ServerName: "blocked.wild.example", InsecureSkipVerify: true}
		if _, err := tls.Dial("tcp", siteAddress+":443", config); err == nil || !strings.Contains(err.Error(), "access denied") {
			t.Errorf("got %v", err)
		}
		expect(t, "blocked blocked.wild.example: the central blocklist has this host")
	})

	t.Run("servers that are special", func(t *testing.T) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		template := &x509.Certificate{SerialNumber: big.NewInt(4), NotAfter: time.Now().Add(time.Hour)}
		der, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		own := w.client(r, false, func(c *tls.Config) {
			c.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
		})
		insecure := w.client(r, false, func(c *tls.Config) { c.InsecureSkipVerify = true })
		for range 2 {
			if _, _, err := get(t, own, "GET", "https://mutual.example/", nil); err != nil {
				t.Error(err)
			}
			if _, _, err := get(t, insecure, "GET", "https://private.example/", nil); err != nil {
				t.Error(err)
			}
			own.CloseIdleConnections()
			insecure.CloseIdleConnections()
		}
		expect(t, "mutual.example: "+unreadMutual, "private.example: "+unreadServer, "mutual.example: "+unreadMutual, "private.example: "+unreadServer)

		conn, err := tls.Dial("tcp", "raw.example:443", w.client(r, false, nil).Transport.(*http.Transport).TLSClientConfig.Clone())
		if err != nil {
			t.Fatal(err)
		}
		// The end of one direction arrives by itself.
		io.WriteString(conn, "\x10\x00"+secret)
		conn.CloseWrite()
		if got, err := io.ReadAll(conn); string(got) != "\x10\x00"+secret+"the end" {
			t.Errorf("got %q, %v", got, err)
		}
		conn.Close()
		expect(t, "raw.example: "+unreadOther)
	})

	t.Run("silent programs", func(t *testing.T) {
		config := w.client(r, false, nil).Transport.(*http.Transport).TLSClientConfig.Clone()
		config.ServerName = "unlisted.example"
		conn, err := tls.Dial("tcp", siteAddress+":443", config)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		time.Sleep(sniffTimeout + 200*time.Millisecond)
		expect(t, "unlisted.example")
		config.ServerName, config.InsecureSkipVerify = "", true
		nameless, err := tls.Dial("tcp", siteAddress+":443", config)
		if err != nil {
			t.Fatal(err)
		}
		nameless.Close()
		expect(t, ": "+unreadHost)
	})

	t.Run("containers stay encrypted", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "internet.pem")
		data, _ := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
		os.WriteFile(file, data, 0o600)
		if got := w.container.do(t, "https https://unlisted.example/ %s", file); got != "200 OK" {
			t.Errorf("got %s", got)
		}
		expect(t, "unlisted.example: "+unreadContainer)
	})

	t.Run("programs that don't accept the certificate", func(t *testing.T) {
		// This program starts with other ciphers than the one above.
		own := w.client(nil, false, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
		if _, _, err := get(t, own, "GET", "https://unlisted.example/", nil); err == nil {
			t.Error("the first connection can't work")
		}
		for _, url := range []string{"https://unlisted.example/", "https://evil.wild.example/", "https://api.example/"} {
			if _, _, err := get(t, own, "GET", url, nil); err != nil {
				t.Errorf("a later connection: %v", err)
			}
		}
		// Others are still read, and one of them can reject just one host.
		other := w.client(r, false, nil)
		if _, _, err := get(t, other, "GET", "https://unlisted.example/", nil); err != nil {
			t.Error(err)
		}
		pinned := w.client(nil, false, nil)
		if _, _, err := get(t, pinned, "GET", "https://api.example/", nil); err == nil {
			t.Error("the first connection can't work")
		}
		if _, _, err := get(t, pinned, "GET", "https://api.example/", nil); err != nil {
			t.Error(err)
		}
		other.CloseIdleConnections()
		if _, _, err := get(t, other, "GET", "https://unlisted.example/b", nil); err != nil {
			t.Error(err)
		}
		expect(t, "unlisted.example: "+rejected, "unlisted.example: "+unreadClient, "evil.wild.example", "api.example: "+unreadClient,
			"GET unlisted.example/", "api.example: "+rejected, "api.example: "+unreadClient, "GET unlisted.example/b")
	})

	// Node.js looks at the certificate after the handshake.
	t.Run("programs that reject the certificate late", func(t *testing.T) {
		ciphers := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}
		dial := func(wait time.Duration) (issuer string) {
			t.Helper()
			conn, err := tls.Dial("tcp", "unlisted.example:443", &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, CipherSuites: ciphers})
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(wait)
			conn.Close()
			return conn.ConnectionState().PeerCertificates[0].Issuer.CommonName
		}
		const own = "ci-guard, for this job only"
		// One that only waits may have accepted the certificate.
		if got := dial(rejectTimeout + 100*time.Millisecond); got != own {
			t.Errorf("got a certificate from %s", got)
		}
		if got := dial(0); got != own {
			t.Errorf("got a certificate from %s", got)
		}
		time.Sleep(50 * time.Millisecond)
		if got := dial(0); got == own {
			t.Error("a later connection got the gateway's certificate too")
		}
		time.Sleep(spareTimeout + 100*time.Millisecond) // it may still turn out to be a spare one
		expect(t, "unlisted.example", "unlisted.example: "+unreadClient, "unlisted.example: "+left)
		// It isn't a rejection if there were requests before.
		c := w.client(r, false, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} })
		if _, _, err := get(t, c, "GET", "https://unlisted.example/a", nil); err != nil {
			t.Fatal(err)
		}
		conn, err := tls.Dial("tcp", "unlisted.example:443", c.Transport.(*http.Transport).TLSClientConfig)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		c.CloseIdleConnections()
		if _, _, err := get(t, c, "GET", "https://unlisted.example/b", nil); err != nil {
			t.Fatal(err)
		}
		expect(t, "GET unlisted.example/a", "unlisted.example", "GET unlisted.example/b")
	})
}

// Some programs, such as go get, open several connections at once, use the first
// that is ready and close the others.
func TestSpareConnections(t *testing.T) {
	w := newWorld(t)
	if w == nil {
		return
	}
	r := startGateway(t, &Config{Policy: readPolicy(policy.VisibilityAll), Cgroup: ownGroup(t)})
	defer r.stop()
	config := w.client(r, false, nil).Transport.(*http.Transport).TLSClientConfig
	dial := func() (conn *tls.Conn, read bool) {
		t.Helper()
		conn, err := tls.Dial("tcp", "unlisted.example:443", config)
		if err != nil {
			t.Fatal(err)
		}
		return conn, conn.ConnectionState().PeerCertificates[0].Issuer.CommonName == "ci-guard, for this job only"
	}
	use := func(conn *tls.Conn, path string) {
		t.Helper()
		defer conn.Close()
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: unlisted.example\r\nConnection: close\r\n\r\n", path)
		if _, err := io.ReadAll(conn); err != nil {
			t.Error(err)
		}
	}
	first, _ := dial()
	spare, _ := dial()
	another, _ := dial()
	spare.Close()
	another.Close()
	time.Sleep(50 * time.Millisecond) // the gateway sees the spare ones end first
	use(first, "/a")
	time.Sleep(200 * time.Millisecond)
	// A later connection is still read.
	later, read := dial()
	if !read {
		t.Error("the gateway gave up on the program")
	}
	use(later, "/b")
	got := r.requests(t)
	slices.Sort(got)
	if want := []string{"GET unlisted.example/a", "GET unlisted.example/b", "unlisted.example", "unlisted.example"}; !slices.Equal(got, want) {
		t.Errorf("recorded %q, want %q", got, want)
	}
}

// hangsUp is a connection that ends without a TLS error: before the other side
// has answered if it is early, or else once it has.
type hangsUp struct {
	net.Conn
	early bool
}

func (c hangsUp) Read(b []byte) (int, error) {
	if !c.early {
		c.Conn.Read(b[:1])
	}
	c.Conn.Close()
	return 0, net.ErrClosed
}

// A program can end a connection during the handshake. One that hasn't seen the
// certificate, such as helm when it is done, can't have rejected it. One that has,
// such as Node.js, must not fail again, even if others like it use the host.
func TestHangsUp(t *testing.T) {
	for _, c := range []struct {
		name  string
		early bool
		want  []string
	}{
		{"before the certificate", true, []string{"GET unlisted.example/a", "GET unlisted.example/b", "unlisted.example"}},
		{"after the certificate", false, []string{"GET unlisted.example/a", "unlisted.example: " + rejected, "unlisted.example: " + unreadClient}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			if w == nil {
				return
			}
			r := startGateway(t, &Config{Policy: readPolicy(policy.VisibilityAll), Cgroup: ownGroup(t)})
			defer r.stop()
			client := w.client(r, false, nil)
			request := func(path string) {
				t.Helper()
				if _, _, err := get(t, client, "GET", "https://unlisted.example"+path, nil); err != nil {
					t.Error(err)
				}
				client.CloseIdleConnections()
			}
			request("/a")
			raw, err := net.Dial("tcp", "unlisted.example:443")
			if err != nil {
				t.Fatal(err)
			}
			config := client.Transport.(*http.Transport).TLSClientConfig.Clone()
			config.ServerName = "unlisted.example"
			if tls.Client(hangsUp{raw, c.early}, config).Handshake() == nil {
				t.Fatal("the handshake didn't end early")
			}
			time.Sleep(100 * time.Millisecond)
			request("/b")
			got := r.requests(t)
			slices.Sort(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("recorded %q, want %q", got, c.want)
			}
		})
	}
}

func TestEnded(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for name, tt := range map[string]struct {
		do   func(*net.TCPConn) error
		want bool
	}{
		"open":   {func(*net.TCPConn) error { return nil }, false},
		"data":   {func(c *net.TCPConn) error { _, err := c.Write([]byte("x")); return err }, false},
		"closed": {func(c *net.TCPConn) error { return c.Close() }, true},
		"reset":  {func(c *net.TCPConn) error { c.SetLinger(0); return c.Close() }, true},
	} {
		program, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if err := tt.do(program.(*net.TCPConn)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
		if got := (&clientConn{TCPConn: c.(*net.TCPConn)}).ended(); got != tt.want {
			t.Errorf("%s: got %v", name, got)
		}
		program.Close()
		c.Close()
	}
}

// What a program surely rejected stays as it is.
func TestRejections(t *testing.T) {
	d := newReader(&Config{Policy: readPolicy(policy.VisibilityAll), Cgroup: 7}, nil, nil)
	d.owner = func(_, _ netip.AddrPort) (uint64, error) { return 7, nil }
	refuses := func(host string) bool {
		return d.refuses(Request{Host: host}, &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}}, "x") == unreadClient
	}
	d.accept("x", "other.example")
	d.reject("x", "spare.example", false)
	d.reject("x", "sure.example", true)
	d.reject("x", "sure.example", false)
	if !refuses("spare.example") || !refuses("sure.example") || refuses("other.example") {
		t.Error("a rejection has no effect")
	}
	d.takeBack("x", "spare.example")
	d.takeBack("x", "sure.example")
	d.takeBack("unknown", "a.example")
	if refuses("spare.example") || !refuses("sure.example") {
		t.Error("only a rejection that isn't sure can be taken back")
	}
}

func TestReadListed(t *testing.T) {
	w := newWorld(t)
	if w == nil {
		return
	}
	group := ownGroup(t)
	r := startGateway(t, &Config{Policy: readPolicy(policy.VisibilityListed), Cgroup: group})
	c, plain := w.client(r, true, nil), w.client(nil, true, nil)
	for _, url := range []string{"https://api.example/repos/evil/x", "https://unlisted.example/", "https://open.example/"} {
		client := plain
		if strings.Contains(url, "api") {
			client = c
		}
		if _, _, err := get(t, client, "POST", url, nil); err != nil {
			t.Errorf("%s: %v", url, err)
		}
	}
	if got, want := r.requests(t), []string{"POST api.example/repos/evil/x", "unlisted.example", "open.example"}; !slices.Equal(got, want) {
		t.Errorf("recorded %q, want %q", got, want)
	}
	// Once the gateway ends, connections work without it.
	if err := r.stop(); err != nil {
		t.Error(err)
	}
	if _, _, err := get(t, w.client(nil, true, nil), "GET", "https://api.example/", nil); err != nil {
		t.Error(err)
	}

	// Docker and other services on the VM don't know the certificate.
	r = startGateway(t, &Config{Policy: readPolicy(policy.VisibilityListed), Cgroup: group + 1})
	defer r.stop()
	if _, _, err := get(t, w.client(nil, true, nil), "GET", "https://api.example/", nil); err != nil {
		t.Error(err)
	}
	if got, want := r.requests(t), []string{"api.example: " + unreadService}; !slices.Equal(got, want) {
		t.Errorf("recorded %q, want %q", got, want)
	}
}

func TestRefuses(t *testing.T) {
	c := &Config{Policy: readPolicy(policy.VisibilityAll), Cgroup: 7}
	java := false
	d := newReader(c, nil, func(_, _ netip.AddrPort) bool { return java })
	both := []uint16{tls.VersionTLS13, tls.VersionTLS12}
	for _, tt := range []struct {
		group uint64
		err   error
		hello tls.ClientHelloInfo
		want  string
	}{
		{7, nil, tls.ClientHelloInfo{SupportedVersions: both}, ""},
		{8, nil, tls.ClientHelloInfo{SupportedVersions: both}, unreadService},
		{0, errors.New("unknown"), tls.ClientHelloInfo{SupportedVersions: both}, unreadService},
		{0, netfilter.ErrNoOwner, tls.ClientHelloInfo{SupportedVersions: both}, unreadContainer},
		{7, nil, tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS11}}, unreadOld},
		{7, nil, tls.ClientHelloInfo{SupportedVersions: both, Extensions: []uint16{0, 5, 10, 17, 43}}, unreadJava},
	} {
		d.owner = func(_, _ netip.AddrPort) (uint64, error) { return tt.group, tt.err }
		if got := d.refuses(Request{Host: "a.example"}, &tt.hello, "x"); got != tt.want {
			t.Errorf("%+v: got %q, want %q", tt, got, tt.want)
		}
	}
	java = true
	d.owner = func(_, _ netip.AddrPort) (uint64, error) { return 7, nil }
	if got := d.refuses(Request{Host: "a.example"}, &tls.ClientHelloInfo{SupportedVersions: both, Extensions: []uint16{17}}, "x"); got != "" {
		t.Errorf("Java that accepts the certificate: got %q", got)
	}
}

func TestQuestions(t *testing.T) {
	r, err := resolver.New(resolver.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	g := &gateway{resolver: r, wake: make(chan struct{}, 1), shut: make(chan struct{}, 1), questions: make(map[string]chan bool)}
	client, server := netip.MustParseAddrPort("10.0.0.4:1"), netip.MustParseAddrPort("192.0.2.1:443")
	if start := time.Now(); g.ask(client, server) || time.Since(start) > time.Second {
		t.Error("without a reader, the answer isn't no at once")
	}
	a, b := net.Pipe()
	defer a.Close()
	go g.stream(t.Context(), b)
	dec := json.NewDecoder(a)
	next := func() *Question {
		var e Event
		if err := dec.Decode(&e); err != nil || e.Question == nil || e.Question.Client != client || e.Question.Server != server {
			t.Errorf("got %+v, %v", e, err)
			return new(Question)
		}
		return e.Question
	}
	for !func() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.watched }() {
		time.Sleep(time.Millisecond)
	}
	answers := make(chan bool)
	ask := func() { answers <- g.ask(client, server) }
	for _, want := range []bool{true, false} {
		go ask()
		fmt.Fprintln(a, next().Answer(want))
		if got := <-answers; got != want {
			t.Errorf("got %v, want %v", got, want)
		}
	}
	// One that comes too late isn't taken for another's.
	go ask()
	late := next()
	if <-answers {
		t.Error("no answer counts as yes")
	}
	go ask()
	q := next()
	fmt.Fprintln(a, late.Answer(true))
	fmt.Fprintln(a, q.Answer(false))
	if <-answers {
		t.Error("the answer to an earlier question was taken")
	}
	if len(g.questions) != 0 {
		t.Errorf("%d answers are still expected", len(g.questions))
	}
}

func TestKindOf(t *testing.T) {
	hello := func(change func(*tls.Config)) *tls.ClientHelloInfo {
		a, b := net.Pipe()
		defer a.Close()
		config := &tls.Config{ServerName: "a.example"}
		change(config)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		go tls.Client(a, config).HandshakeContext(ctx)
		var got *tls.ClientHelloInfo
		tls.Server(b, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			got = h
			return nil, errors.New("enough")
		}}).HandshakeContext(ctx)
		return got
	}
	one := hello(func(*tls.Config) {})
	two := hello(func(c *tls.Config) { c.ServerName = "b.example" })
	// What changes each time doesn't count.
	slices.Reverse(two.Extensions)
	two.Extensions = append(two.Extensions, 0x1a1a, extensionPadding, extensionPreSharedKey)
	two.CipherSuites = append([]uint16{0xfafa}, two.CipherSuites...)
	if kindOf(one) != kindOf(two) {
		t.Errorf("%s isn't %s", kindOf(one), kindOf(two))
	}
	if other := hello(func(c *tls.Config) { c.NextProtos = []string{"h2"} }); kindOf(one) == kindOf(other) {
		t.Error("different programs look alike")
	}
}

func TestAuthorityForAll(t *testing.T) {
	a, err := NewAuthority(&Config{Policy: readPolicy(policy.VisibilityAll)})
	if err != nil {
		t.Fatal(err)
	}
	s, err := newSigner(a)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.certificate("any.example.com")
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(c.Certificate[0])
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(a.Certificate))
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "any.example.com", Roots: roots}); err != nil {
		t.Error(err)
	}
}
