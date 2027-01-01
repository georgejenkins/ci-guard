package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/netfilter"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/resolver"
)

// Request is one connection to a web port, or one request if it could be read.
type Request struct {
	Time time.Time
	// Opened is when the program made the connection that it used.
	Opened time.Time
	// Client is the program's own socket, and Server where it connected to.
	Client, Server netip.AddrPort
	Host           string // empty if the program didn't say
	Method, Path   string // empty if the traffic isn't decrypted
	Blocked        bool
	Reason         string // why it was blocked or failed
	// Unread says why the requests on a connection can't be read, although the
	// policy asks for that.
	Unread string `json:",omitempty"`
}

const (
	maxConnections = 4096
	helloTimeout   = 15 * time.Second
	// sniffTimeout is how long a program has to say something first in monitor
	// mode. Without that, the server may be meant to speak first.
	sniffTimeout = 3 * time.Second
	maxHeaders   = 64 << 10
)

// proxy gets every connection to ports 80 and 443. In enforce mode it passes
// on only what the policy allows, to addresses that it looks up itself. In
// monitor mode it blocks only the hosts on the blocklist, and passes the rest
// on. It may read the requests on the way, but doesn't change them.
type proxy struct {
	policy  *policy.Effective
	enforce bool
	signer  *signer
	reader  *reader // nil if nothing is read in monitor mode
	log     func(Request)

	tracker   *netfilter.Tracker
	listeners []net.Listener
	port      uint16
	dialer    *net.Dialer // for allowed hosts
	direct    *net.Dialer // for monitor mode
	transport *http.Transport
	web       *http.Server
	accepted  chan net.Conn // connections for web
	slots     chan struct{}
	dropped   atomic.Int64
	done      chan struct{}
	check     atomic.Pointer[chan struct{}]
}

// newProxy listens on a free port. In monitor mode, authority may be nil.
func newProxy(c *Config, record func(Request), ask func(client, server netip.AddrPort) bool) (*proxy, error) {
	p := c.Policy
	x := &proxy{
		policy: p, enforce: p.Mode == policy.ModeEnforce, log: record,
		accepted: make(chan net.Conn), slots: make(chan struct{}, maxConnections), done: make(chan struct{}),
	}
	x.dialer, x.direct = netfilter.Dialer(resolver.SystemServers().Replace), &net.Dialer{Timeout: 30 * time.Second, Control: netfilter.SetMark}
	x.dialer.ControlContext, x.dialer.Control = nil, func(network, address string, c syscall.RawConn) error {
		if to, err := netip.ParseAddrPort(address); err != nil || !reachable(to.Addr()) {
			return errAddress
		}
		return netfilter.SetMark(network, address, c)
	}
	var err error
	if x.tracker, err = netfilter.NewTracker(); err != nil {
		return nil, err
	}
	if x.enforce || c.reads() {
		if x.signer, err = newSigner(c.Authority); err != nil {
			x.tracker.Close()
			return nil, fmt.Errorf("reading the certificate authority: %w", err)
		}
	}
	if c.reads() {
		x.reader = newReader(c, x.signer, ask)
	}
	for _, family := range []string{"4", "6"} {
		l, err := net.Listen("tcp"+family, fmt.Sprintf(":%d", x.port))
		if family == "6" && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EADDRNOTAVAIL)) {
			break // this VM has no IPv6
		} else if err != nil {
			x.close()
			return nil, err
		}
		x.listeners = append(x.listeners, l)
		x.port = uint16(l.Addr().(*net.TCPAddr).Port)
	}
	x.transport = newTransport(x)
	x.web = x.newServer()
	go x.web.Serve(x)
	for _, l := range x.listeners {
		go x.serve(l)
	}
	return x, nil
}

func (x *proxy) close() {
	close(x.done)
	for _, l := range x.listeners {
		l.Close()
	}
	if x.web != nil {
		x.web.Close()
	}
	x.tracker.Close()
}

// Accept, Close and Addr make the proxy the listener of its own web server.
func (x *proxy) Accept() (net.Conn, error) {
	select {
	case c := <-x.accepted:
		return c, nil
	case <-x.done:
		return nil, net.ErrClosed
	}
}

func (x *proxy) Close() error   { return nil }
func (x *proxy) Addr() net.Addr { return x.listeners[0].Addr() }

func (x *proxy) serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case x.slots <- struct{}{}:
		default:
			x.dropped.Add(1)
			c.Close()
			continue
		}
		go x.handle(&clientConn{TCPConn: c.(*net.TCPConn), release: func() { <-x.slots }})
	}
}

// clientConn is a program's connection.
type clientConn struct {
	*net.TCPConn
	read    []byte // what was read already and must be read again
	info    connInfo
	release func()
	closed  atomic.Bool
}

type connInfo struct {
	opened         time.Time
	client, server netip.AddrPort
	scheme         string
	host           string // the server name in TLS
}

// ended reports whether the program has closed the connection already, and sent
// nothing that wasn't read.
func (c *clientConn) ended() bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	ended := false
	err = raw.Control(func(fd uintptr) {
		n, _, err := unix.Recvfrom(int(fd), make([]byte, 1), unix.MSG_PEEK|unix.MSG_DONTWAIT)
		ended = n == 0 && err == nil || err == unix.ECONNRESET
	})
	return ended && err == nil
}

func (c *clientConn) Read(b []byte) (int, error) {
	if len(c.read) > 0 {
		n := copy(b, c.read)
		c.read = c.read[n:]
		return n, nil
	}
	return c.TCPConn.Read(b)
}

// WriteTo lets the kernel copy the rest of the connection's data by itself.
func (c *clientConn) WriteTo(w io.Writer) (int64, error) {
	n, err := w.Write(c.read)
	c.read = nil
	if err != nil {
		return int64(n), err
	}
	rest, err := io.Copy(w, c.TCPConn)
	return int64(n) + rest, err
}

func (c *clientConn) Close() error {
	if c.closed.Swap(true) {
		return net.ErrClosed
	}
	c.release()
	return c.TCPConn.Close()
}

func (x *proxy) handle(c *clientConn) {
	start := time.Now()
	client, server, err := x.tracker.Original("tcp", addrPort(c.RemoteAddr()), addrPort(c.LocalAddr()))
	if err != nil {
		x.dropped.Add(1)
		c.Close()
		return
	}
	if server.Port() != 80 && server.Port() != 443 {
		c.Close() // it came straight to this port and wasn't redirected
		return
	}
	if server == checkServer {
		if ch := x.check.Swap(nil); ch != nil {
			close(*ch)
		}
		c.Close()
		return
	}
	c.info = connInfo{opened: start, client: client, server: server, scheme: "http"}
	r := Request{Time: start, Opened: start, Client: client, Server: server}
	switch {
	case !x.enforce:
		x.monitor(c, r)
	case server.Port() == 443:
		x.tls(c, r)
	default:
		x.accept(c)
	}
}

// accept passes a connection to the web server.
func (x *proxy) accept(c net.Conn) {
	select {
	case x.accepted <- c:
	case <-x.done:
		c.Close()
	}
}

func (x *proxy) monitor(c *clientConn, r Request) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(sniffTimeout))
	var hello *tls.ClientHelloInfo
	var isTLS bool
	r.Host, hello, isTLS = sniff(c)
	if r.Host != "" && x.policy.Blocks(r.Host) {
		r.Blocked, r.Reason = true, "the central blocklist has this host"
		x.log(r)
		x.refuse(c, isTLS, r)
		return
	}
	if x.reader != nil {
		handled, unread := x.read(c, r, hello, isTLS)
		if handled {
			return
		}
		r.Unread = unread
	}
	x.log(r)
	up, err := x.direct.Dial("tcp", r.Server.String())
	if err != nil {
		c.SetLinger(0) // the program sees an error at once, not an empty answer
		return
	}
	defer up.Close()
	netfilter.Relay(c, up)
}

// sniff finds the host in what a program sends first, without using it up. hello
// is nil if that isn't TLS or can't be read.
func sniff(c *clientConn) (host string, hello *tls.ClientHelloInfo, isTLS bool) {
	first := make([]byte, 1)
	if _, err := io.ReadFull(c, first); err != nil {
		return "", nil, false
	}
	c.read = first
	if first[0] == recordHandshake {
		hello, err := readHello(c)
		if err != nil {
			return "", nil, true
		}
		return cleanHost(hello.ServerName), hello, true
	}
	buf := make([]byte, 0, 4<<10)
	for len(buf) < maxHeaders && !bytes.Contains(buf, []byte("\r\n\r\n")) && couldBeHTTP(buf) {
		chunk := make([]byte, 4<<10)
		n, err := c.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if err != nil {
			break
		}
	}
	c.read = append(buf, c.read...)
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(buf)))
	if err != nil {
		return "", nil, false
	}
	return hostOnly(req.Host), nil, false
}

// couldBeHTTP reports whether data can be the start of a request.
func couldBeHTTP(data []byte) bool {
	method, _, _ := bytes.Cut(data, []byte(" "))
	for _, b := range method {
		if b < 'A' || b > 'Z' {
			return false
		}
	}
	return len(method) <= 20
}

func (x *proxy) refuse(c *clientConn, isTLS bool, r Request) {
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if isTLS {
		// A fatal alert: access denied.
		c.Write([]byte{recordAlert, 3, 3, 0, 2, 2, 49})
		return
	}
	body := refusal(r)
	fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

func refusal(r Request) string {
	return fmt.Sprintf("ci-guard blocked this request, because %s.\n", r.Reason)
}

func (x *proxy) tls(c *clientConn, r Request) {
	handed := false
	defer func() {
		if !handed {
			c.Close()
		}
	}()
	block := func(reason string) {
		r.Blocked, r.Reason = true, reason
		x.log(r)
		x.refuse(c, true, r)
	}
	c.SetDeadline(time.Now().Add(helloTimeout))
	hello, err := readHello(c)
	if err != nil {
		block("it isn't HTTPS")
		return
	}
	c.SetDeadline(time.Time{})
	if r.Host = cleanHost(hello.ServerName); r.Host == "" {
		block("it doesn't name a host")
		return
	}
	switch x.policy.Access(r.Host) {
	case policy.Denied:
		block(x.denied(r.Host))
	case policy.Open:
		up, err := x.dial(context.Background(), r.Host, "443")
		if err != nil {
			r.Reason = failure(err)
			x.log(r)
			return
		}
		defer up.Close()
		x.log(r)
		netfilter.Relay(c, up)
	case policy.Limited:
		c.info.scheme, c.info.host = "https", r.Host
		cert, err := x.signer.certificate(r.Host)
		if err != nil {
			block("ci-guard can't make a certificate: " + err.Error())
			return
		}
		if c.ended() {
			// It had no use for the connection, and never saw the certificate.
			x.log(r)
			return
		}
		conn := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{"h2", "http/1.1"}})
		ctx, cancel := context.WithTimeout(context.Background(), helloTimeout)
		err = conn.HandshakeContext(ctx)
		cancel()
		if err != nil {
			r.Reason = rejected
			x.log(r)
			return
		}
		handed = true
		x.accept(conn)
	}
}

func (x *proxy) denied(host string) string {
	if x.policy.Blocks(host) {
		return "the central blocklist has this host"
	}
	return "the policy doesn't list this host"
}

// A TLS connection starts with a record of the first kind.
const (
	recordHandshake = 22
	recordAlert     = 21
)

// readHello reads the first TLS message and leaves it to be read again.
func readHello(c *clientConn) (*tls.ClientHelloInfo, error) {
	rec := &recording{clientConn: c}
	var hello *tls.ClientHelloInfo
	stop := errors.New("this is enough")
	err := tls.Server(rec, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		hello = h
		return nil, stop
	}}).Handshake()
	c.read = append(rec.data, c.read...)
	if hello == nil {
		return nil, err
	}
	return hello, nil
}

// recording keeps what is read and sends nothing.
type recording struct {
	*clientConn
	data []byte
}

func (r *recording) Read(b []byte) (int, error) {
	n, err := r.clientConn.Read(b)
	r.data = append(r.data, b[:n]...)
	return n, err
}

func (r *recording) Write(b []byte) (int, error) { return len(b), nil }

type infoKey struct{}

func (x *proxy) newServer() *http.Server {
	return &http.Server{
		Handler: http.HandlerFunc(x.request),
		// Every request gets the same checks.
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            30 * time.Second,
		IdleTimeout:                  5 * time.Minute,
		MaxHeaderBytes:               maxHeaders,
		ErrorLog:                     log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if t, ok := c.(*tls.Conn); ok {
				c = t.NetConn()
			}
			return context.WithValue(ctx, infoKey{}, &c.(*clientConn).info)
		},
	}
}

// request handles one request that could be read.
func (x *proxy) request(w http.ResponseWriter, req *http.Request) {
	info := req.Context().Value(infoKey{}).(*connInfo)
	r := Request{Time: time.Now(), Opened: info.opened, Client: info.client, Server: info.server, Host: hostOnly(req.Host), Method: req.Method}
	path, pathErr := policy.CleanPath(req.URL.EscapedPath())
	r.Path = cleanPath(req.URL)
	code, port := http.StatusForbidden, map[string]string{"http": "80", "https": "443"}[info.scheme]
	access := x.policy.Access(r.Host)
	switch _, p, err := net.SplitHostPort(req.Host); {
	case r.Host == "":
		r.Reason = "it doesn't name a host"
	case err == nil && p != port:
		r.Reason = "it names another port"
	case info.host != "" && r.Host != info.host:
		code = http.StatusMisdirectedRequest
		r.Reason = "it names another host than its connection does, which is " + info.host
	case access == policy.Denied:
		r.Reason = x.denied(r.Host)
	case req.Method == http.MethodConnect:
		r.Reason = "it asks for a tunnel"
	case access == policy.Limited && pathErr != nil:
		r.Reason = pathErr.Error()
	case access == policy.Limited && !x.policy.AllowsRequest(r.Host, req.Method, path):
		r.Reason = "the policy doesn't allow this method and path"
	}
	if r.Reason != "" {
		r.Blocked = true
		x.log(r)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Ci-Guard", "blocked")
		w.WriteHeader(code)
		io.WriteString(w, refusal(r))
		return
	}
	x.log(r)
	x.forward(info.scheme, r).ServeHTTP(w, req)
}

// cleanPath returns a path as the policy sees it, or as it is if the policy
// can't check it.
func cleanPath(u *url.URL) string {
	if p, err := policy.CleanPath(u.EscapedPath()); err == nil {
		return p
	}
	return u.EscapedPath()
}

func (x *proxy) forward(scheme string, r Request) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host, p.Out.Host = scheme, r.Host, p.In.Host
			p.Out.URL.RawQuery = p.In.URL.RawQuery // even if it is unusual
			for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if v, ok := p.In.Header[h]; ok {
					p.Out.Header[h] = v
				}
			}
		},
		Transport:     x.transport,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
		ModifyResponse: func(res *http.Response) error {
			res.Header.Del("Alt-Svc") // it points at ports that are closed
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			if req.Context().Err() != nil {
				return // the program went away
			}
			r.Reason = failure(err)
			x.log(r)
			http.Error(w, "ci-guard couldn't pass on this request: "+r.Reason, http.StatusBadGateway)
		},
	}
}
