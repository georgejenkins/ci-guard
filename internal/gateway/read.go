package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/netfilter"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

// reader decides which connections are read in monitor mode. A job must work
// as it does without ci-guard, so what can't be read stays encrypted.
type reader struct {
	config *Config
	policy *policy.Effective
	signer *signer
	owner  func(client, server netip.AddrPort) (uint64, error)
	// trusts reports whether a Java program accepts the certificates.
	trusts func(client, server netip.AddrPort) bool
	roots  *x509.CertPool // the VM's own if nil

	programs *programs

	mu sync.Mutex
	// servers says why the requests to a host can't be read.
	servers map[string]string
}

// programs remembers which programs accept the certificates.
type programs struct {
	mu      sync.Mutex
	clients map[string]*client
}

func newPrograms() *programs { return &programs{clients: make(map[string]*client)} }

// client is what is known about programs that begin connections alike. They
// have the same TLS library, and mostly also the same list of certificates.
type client struct {
	accepted map[string]bool // by host
	// rejected has false for a host if the program only closed a connection to it,
	// which could have been one that it didn't need.
	rejected map[string]bool
}

const (
	readTimeout = 10 * time.Second
	// rejectTimeout is how long a program takes to end a connection if it checks
	// the certificate only after the handshake, as Node.js and some versions of
	// curl do.
	rejectTimeout = time.Second
	// spareTimeout is how long a program may take to use another connection if it
	// closes one without a request. Some open several at once and need only one.
	spareTimeout = time.Second
	maxServers   = 10000
	maxClients   = 1000

	// These end up in reports.
	rejected = "the program didn't accept ci-guard's certificate"
	// left is for what looks the same in the gateway as a connection that the
	// program didn't need.
	left = "the program closed the connection without a request, probably because of ci-guard's certificate"

	unreadClient    = "the program doesn't accept ci-guard's certificate"
	unreadContainer = "it comes from a container"
	unreadService   = "it comes from another service on the VM, such as Docker"
	unreadJava      = "this Java program has its own list of certificates"
	unreadServer    = "the VM doesn't trust the server's certificate"
	unreadMutual    = "the server asks for the program's own certificate"
	unreadOld       = "the program uses an old version of TLS"
	unreadHost      = "the program doesn't name a host"
	unreadTLS       = "the connection can't be read as TLS"
	unreadFailed    = "ci-guard can't connect to the server in the same way"
	unreadOther     = "it isn't HTTP"
)

func newReader(c *Config, s *signer, trusts func(client, server netip.AddrPort) bool) *reader {
	return &reader{
		config: c, policy: c.Policy, signer: s, owner: netfilter.Owner, trusts: trusts,
		servers: make(map[string]string), programs: newPrograms(),
	}
}

// read passes on a connection and reads its requests. If that can't be done, it
// leaves the connection as it is, and says why if the policy asks for more.
func (x *proxy) read(c *clientConn, r Request, hello *tls.ClientHelloInfo, isTLS bool) (handled bool, unread string) {
	d := x.reader
	switch {
	case r.Host == "" && isTLS && d.policy.TLSVisibility == policy.VisibilityAll:
		if hello == nil {
			return false, unreadTLS
		}
		return false, unreadHost
	case r.Host == "" || !d.policy.Reads(r.Host):
		return false, ""
	case !isTLS:
		up, err := x.direct.Dial("tcp", r.Server.String())
		if err != nil {
			return false, ""
		}
		defer up.Close()
		x.relay(c, up, r, func(bool) string { return "" })
		return true, ""
	}
	kind := kindOf(hello)
	if why := d.refuses(r, hello, kind); why != "" {
		return false, why
	}
	up, why := x.connect(r, hello)
	if why != "" {
		d.mu.Lock()
		if len(d.servers) < maxServers && why != unreadFailed {
			d.servers[r.Host] = why
		}
		d.mu.Unlock()
		return false, why
	} else if up == nil {
		return false, "" // this fails again, and then the program gets to know
	}
	defer up.Close()
	cert, err := d.signer.certificate(r.Host)
	if err != nil {
		return false, unreadFailed
	}
	config := &tls.Config{Certificates: []tls.Certificate{*cert}}
	if p := up.ConnectionState().NegotiatedProtocol; p != "" {
		config.NextProtos = []string{p}
	}
	conn := tls.Server(c, config)
	ctx, cancel := context.WithTimeout(context.Background(), helloTimeout)
	err = conn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		c.Close() // the next line can wait
		r.Reason = d.programs.refused(kind, r.Host, err)
		x.log(r)
		return true, ""
	}
	begin := time.Now()
	x.relay(conn, up, r, func(data bool) string {
		if data {
			d.programs.accept(kind, r.Host)
			return ""
		}
		if time.Since(begin) > rejectTimeout {
			return ""
		}
		return d.programs.hungUp(kind, r.Host)
	})
	return true, ""
}

// refuses says why the requests on a connection to a host can't be read, if
// that is known before anything is changed.
func (d *reader) refuses(r Request, hello *tls.ClientHelloInfo, kind string) string {
	switch group, err := d.owner(r.Client, r.Server); {
	case errors.Is(err, netfilter.ErrNoOwner):
		if !slices.Contains(d.config.Addresses, r.Client.Addr()) {
			return unreadContainer
		}
	case err != nil || group != d.config.Cgroup:
		return unreadService
	}
	switch {
	case !slices.ContainsFunc(hello.SupportedVersions, func(v uint16) bool { return v == tls.VersionTLS12 || v == tls.VersionTLS13 }):
		return unreadOld
	// A build fails if one of Java's connections does, so this isn't tried.
	case slices.Contains(hello.Extensions, extensionStatusV2) && !d.trusts(r.Client, r.Server):
		return unreadJava
	}
	d.mu.Lock()
	why := d.servers[r.Host]
	d.mu.Unlock()
	if why == "" && d.programs.rejects(kind, r.Host) {
		why = unreadClient
	}
	return why
}

// refused returns why a handshake with a program failed. A program that doesn't
// accept the certificate says so. One that only hangs up may have had no use for
// the connection.
func (d *programs) refused(kind, host string, err error) string {
	for _, end := range []error{io.EOF, io.ErrUnexpectedEOF, unix.ECONNRESET, unix.EPIPE} {
		if errors.Is(err, end) {
			return d.hungUp(kind, host)
		}
	}
	d.reject(kind, host, true)
	return rejected
}

// hungUp waits for a program that closed a connection to use another one, and
// returns what went wrong if it doesn't.
func (d *programs) hungUp(kind, host string) string {
	if d.accepts(kind, host) {
		return ""
	}
	// The program's next connection has to work, so this can't wait.
	d.reject(kind, host, false)
	for end := time.Now().Add(spareTimeout); time.Now().Before(end); time.Sleep(spareTimeout / 50) {
		if d.accepts(kind, host) {
			d.takeBack(kind, host)
			return ""
		}
	}
	return left
}

// rejects reports whether connections of this kind to a host have to be left
// alone.
func (d *programs) rejects(kind, host string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	// One connection fails before this is known. A program that never accepted
	// the certificate doesn't get to fail for a second host.
	if k := d.clients[kind]; k != nil {
		if _, ok := k.rejected[host]; ok || (len(k.accepted) == 0 && len(k.rejected) > 0) {
			return true
		}
	}
	return false
}

// accepts reports whether a program of this kind made a request to a host.
func (d *programs) accepts(kind, host string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	k := d.clients[kind]
	return k != nil && k.accepted[host]
}

// accept records that a program of this kind made a request to a host.
func (d *programs) accept(kind, host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if k := d.client(kind); k != nil && len(k.accepted) < maxServers {
		k.accepted[host] = true
	}
}

// reject records that a program of this kind doesn't accept the certificate for
// a host. sure is false if it only closed the connection.
func (d *programs) reject(kind, host string, sure bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if k := d.client(kind); k != nil && len(k.rejected) < maxServers {
		k.rejected[host] = k.rejected[host] || sure
	}
}

// takeBack forgets a rejection that wasn't sure.
func (d *programs) takeBack(kind, host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if k := d.clients[kind]; k != nil && !k.rejected[host] {
		delete(k.rejected, host)
	}
}

// client returns what is known about a kind of program, or nil if there are too
// many. d.mu must be held.
func (d *programs) client(kind string) *client {
	k := d.clients[kind]
	if k == nil && len(d.clients) < maxClients {
		k = &client{accepted: make(map[string]bool), rejected: make(map[string]bool)}
		d.clients[kind] = k
	}
	return k
}

// connect begins TLS with a server as the program would. It returns nothing if
// there is no connection at all.
func (x *proxy) connect(r Request, hello *tls.ClientHelloInfo) (up *tls.Conn, unread string) {
	conn, err := x.direct.Dial("tcp", r.Server.String())
	if err != nil {
		return nil, ""
	}
	mutual := false
	up = tls.Client(conn, &tls.Config{
		ServerName: r.Host, NextProtos: hello.SupportedProtos, RootCAs: x.reader.roots,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			mutual = true
			return new(tls.Certificate), nil
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	err = up.HandshakeContext(ctx)
	if err == nil && !mutual {
		return up, ""
	}
	conn.Close()
	var invalid *tls.CertificateVerificationError
	switch {
	case mutual:
		return nil, unreadMutual
	case errors.As(err, &invalid):
		return nil, unreadServer
	}
	return nil, unreadFailed
}

// relay passes on a connection both ways, and logs the requests on it. If there
// are none for a while, it logs the connection itself. begin is told whether
// the program sends something before it ends the connection, and returns what
// went wrong.
func (x *proxy) relay(c, up net.Conn, r Request, begin func(data bool) (reason string)) {
	var once sync.Once
	requests := &stream{}
	requests.request = func(method, host, path string) {
		once.Do(func() {})
		q := r
		q.Time, q.Method, q.Path = time.Now(), method, path
		if host != "" {
			q.Host = host
		}
		x.log(q)
	}
	alone := func() { once.Do(func() { x.log(r) }) }
	timer := time.AfterFunc(sniffTimeout, alone)
	program := &opening{tapped: tapped{c, requests}, begin: func(data bool) {
		if why := begin(data); why != "" {
			once.Do(func() {
				q := r
				q.Reason = why
				x.log(q)
			})
		}
	}}
	netfilter.Relay(program, tapped{up, io.Discard})
	timer.Stop()
	if requests.state == notHTTP {
		r.Unread = unreadOther
	}
	alone()
}

// tapped is a connection that shows what is read from it.
type tapped struct {
	net.Conn
	seen io.Writer
}

func (t tapped) Read(b []byte) (int, error) {
	n, err := t.Conn.Read(b)
	t.seen.Write(b[:n])
	return n, err
}

// opening is a tapped connection that tells how it begins: with data, or with
// its end.
type opening struct {
	tapped
	once  sync.Once
	begin func(data bool)
}

func (o *opening) Read(b []byte) (int, error) {
	n, err := o.tapped.Read(b)
	// If the server failed, the gateway closed the connection.
	if n > 0 || err != nil && !errors.Is(err, net.ErrClosed) {
		o.once.Do(func() { o.begin(n > 0) })
	}
	return n, err
}

// CloseWrite says that nothing else comes, as the other side did.
func (t tapped) CloseWrite() error {
	c := t.Conn
	if s, ok := c.(*tls.Conn); ok {
		if err := s.CloseWrite(); err != nil {
			return err
		}
		c = s.NetConn()
	}
	if s, ok := c.(interface{ CloseWrite() error }); ok {
		return s.CloseWrite()
	}
	return nil
}

// Extensions that a program sends first. Only Java uses the first one.
const (
	extensionStatusV2     = 17
	extensionPadding      = 21
	extensionPreSharedKey = 41
	extensionEarlyData    = 42
	extensionCookie       = 44
)

// kindOf describes how a program begins a connection, without what changes each
// time.
func kindOf(h *tls.ClientHelloInfo) string {
	steady := func(list []uint16) (out []uint16) {
		for _, v := range list {
			switch v {
			case extensionPadding, extensionPreSharedKey, extensionEarlyData, extensionCookie:
				continue
			}
			if v&0x0f0f != 0x0a0a { // a value that only tests the server
				out = append(out, v)
			}
		}
		return out
	}
	extensions := steady(h.Extensions)
	slices.Sort(extensions) // some programs shuffle them
	return fmt.Sprint(steady(h.CipherSuites), extensions, h.SupportedProtos, h.SignatureSchemes)
}
