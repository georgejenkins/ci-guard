// Package resolver records a VM's DNS lookups, and can refuse some. The
// kernel's rules hand it every query to port 53, from the VM and its
// containers. It passes each one on to the server that the program chose, so
// programs keep working as before.
package resolver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/netfilter"
)

// Query is one lookup and its answer.
type Query struct {
	Time     time.Time
	Protocol string // udp or tcp
	// Client is the program's own socket, and Server the one it asked.
	Client, Server netip.AddrPort
	Name           string // lower case, without the last dot; empty if unreadable
	Type           string // such as A or AAAA
	Result         string // such as NOERROR or NXDOMAIN, or empty if none came
	Addrs          []netip.Addr
	Blocked        bool // the program was told that the name doesn't exist
}

// Options say what a resolver does with queries.
type Options struct {
	// Log is called once for each query, after its answer.
	Log func(Query)
	// Blocked reports whether a name may not be looked up. If it is nil, every
	// name may.
	Blocked func(name string) bool
	// Alias reports whether a blocked name may be looked up after all because
	// a name that isn't blocked is an alias for it. The VM's own resolver
	// sometimes looks up the two separately. If it is nil, none may.
	Alias func(name string) bool
	// Strict leaves a build no other way to send data. Queries go only to the
	// VM's own servers, with only a name and a type.
	Strict bool
	// Direct asks a server outside the VM too if one on the VM says that a name
	// is the VM itself. Programs would connect to a proxy there, which nothing
	// else sees.
	Direct bool

	servers Servers // the VM's own, unless a test sets others
}

const (
	maxInFlight = 2000
	maxKnown    = 10000 // aliases
	udpTimeout  = 10 * time.Second
	askAgain    = time.Second // programs give up after about five
	tcpIdle     = 2 * time.Minute
	maxMessage  = 64 << 10
)

// Resolver answers redirected queries.
type Resolver struct {
	Options
	tracker  *netfilter.Tracker
	udp      []*udpSocket
	tcp      []net.Listener
	port     uint16
	inFlight chan struct{}
	dialer   net.Dialer

	stop   context.CancelFunc
	ctx    context.Context
	checks sync.Map // name -> chan struct{}

	mu      sync.Mutex
	aliases map[string]bool // the names that answers led to
	dropped int
	err     error // the last failure to find where a query was going
}

// New opens a resolver on a free port. Queries arrive once the kernel's rules
// redirect them to Port.
func New(o Options) (*Resolver, error) {
	ctx, stop := context.WithCancel(context.Background())
	r := &Resolver{
		Options:  o,
		inFlight: make(chan struct{}, maxInFlight),
		dialer:   net.Dialer{Timeout: udpTimeout, Control: netfilter.SetMark},
		ctx:      ctx,
		stop:     stop,
	}
	if r.servers == nil {
		r.servers = SystemServers()
	}
	var err error
	if r.tracker, err = netfilter.NewTracker(); err != nil {
		r.Close()
		return nil, fmt.Errorf("opening the kernel's connection table: %w", err)
	}
	if err := r.listen(); err != nil {
		r.Close()
		return nil, err
	}
	for _, s := range r.udp {
		go r.serveUDP(s)
	}
	for _, l := range r.tcp {
		go r.serveTCP(l)
	}
	return r, nil
}

// Port is where the resolver listens, for UDP and TCP.
func (r *Resolver) Port() uint16 { return r.port }

// Servers are the VM's own DNS servers.
type Servers []netip.AddrPort

// SystemServers reads the VM's settings. The first file has the servers that
// systemd-resolved asks.
func SystemServers() Servers {
	return listServers("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf")
}

func listServers(files ...string) (out []netip.AddrPort) {
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(data)) {
			f := strings.Fields(line)
			if len(f) < 2 || f[0] != "nameserver" {
				continue
			}
			if addr, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, netip.AddrPortFrom(addr, 53))
			}
		}
	}
	return out
}

// stub is where systemd-resolved listens. In enforce mode its own queries go
// through a resolver like this one too.
var stub = netip.MustParseAddrPort("127.0.0.53:53")

// Replace returns the server that gets a query sent to server, if programs may
// not choose one.
//
// Some hosted runners have another DNS server on the VM, which GitHub adds to
// the VM's settings. It says that api.github.com is a proxy on the VM, and that
// would keep the traffic away from ci-guard's. A server outside the VM is asked
// instead.
func (s Servers) Replace(server netip.AddrPort) netip.AddrPort {
	listed := slices.Contains(s, server)
	remote := s.remote()
	switch {
	case server == stub, listed && !server.Addr().IsLoopback():
		return server
	case server.Addr().IsLoopback() && !listed:
		// Only root can have a server on this port of the VM itself.
		return server
	case remote >= 0:
		return s[remote]
	case len(s) > 0 && !listed:
		return s[0]
	}
	return server
}

// remote returns the index of the first server outside the VM, or -1.
func (s Servers) remote() int {
	return slices.IndexFunc(s, func(a netip.AddrPort) bool { return !a.Addr().IsLoopback() })
}

// OwnNames returns a function that reports whether a name is the VM's own, with
// or without its domain. Programs such as sudo and git look it up.
func OwnNames() func(name string) bool {
	self, _ := os.Hostname()
	return ownNames(self, "/run/systemd/resolve/resolv.conf", "/etc/resolv.conf")
}

func ownNames(self string, files ...string) func(string) bool {
	self = strings.ToLower(self)
	names := map[string]bool{"localhost": true, self: true}
	for _, name := range files {
		data, _ := os.ReadFile(name)
		for line := range strings.Lines(string(data)) {
			f := strings.Fields(line)
			if len(f) < 2 || (f[0] != "search" && f[0] != "domain") {
				continue
			}
			for _, domain := range f[1:] {
				names[self+"."+strings.ToLower(strings.Trim(domain, "."))] = true
			}
		}
	}
	delete(names, "")
	return func(name string) bool { return names[strings.ToLower(name)] }
}

func (r *Resolver) upstream(server netip.AddrPort) netip.AddrPort {
	if !r.Strict {
		return server
	}
	return r.servers.Replace(server)
}

// decide returns the message to pass on, or the answer to give instead.
func (r *Resolver) decide(msg []byte, q query) (forward, answer []byte, blocked bool) {
	if r.Strict && !q.plain() {
		return nil, q.failure(), true
	}
	for _, question := range q.questions {
		if r.Blocked != nil && r.Blocked(question.name) && !r.isAlias(question.name) {
			return nil, q.reply(dnsmessage.RCodeNameError), true
		}
	}
	if answer := q.local(); answer != nil {
		return nil, answer, false
	}
	if r.Strict {
		return q.clean(), nil, false
	}
	return msg, nil, false
}

// direct returns the answer that a program gets from a server on the VM. If that
// says that a name is the VM itself, it is the one from outside, or the same
// one if there is none.
func (r *Resolver) direct(q query, server netip.AddrPort, msg []byte) []byte {
	remote := r.servers.remote()
	if !r.Direct || remote < 0 || server == stub || !server.Addr().IsLoopback() || !slices.Contains(r.servers, server) ||
		!q.plain() || !readAnswer(msg).inside() {
		return msg
	}
	other, err := r.forwardUDP(q.msg, r.servers[remote], askAgain)
	if err != nil || truncated(other) {
		return msg
	}
	if a := readAnswer(other); len(a.addrs) == 0 || a.inside() {
		return msg
	}
	return other
}

// learn remembers which names the answer to an allowed query led to.
func (r *Resolver) learn(q query, a answer) {
	if r.Alias == nil || len(q.questions) != 1 {
		return
	}
	for _, name := range a.targets(q.questions[0].name) {
		if !r.Alias(name) {
			return
		}
		r.mu.Lock()
		if r.aliases == nil || len(r.aliases) >= maxKnown {
			r.aliases = make(map[string]bool)
		}
		r.aliases[name] = true
		r.mu.Unlock()
	}
}

func (r *Resolver) isAlias(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.aliases[name]
}

// listen opens the same port for UDP and TCP, on IPv4 and IPv6 if it is there.
func (r *Resolver) listen() error {
	var err error
	for range 20 {
		if err = r.tryListen(); err == nil {
			return nil
		}
		r.closeSockets()
	}
	return err
}

func (r *Resolver) tryListen() error {
	r.port = 0
	for _, family := range []string{"4", "6"} {
		l, err := net.Listen("tcp"+family, fmt.Sprintf(":%d", r.port))
		if family == "6" && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EADDRNOTAVAIL)) {
			return nil // this VM has no IPv6
		} else if err != nil {
			return err
		}
		r.tcp = append(r.tcp, l)
		r.port = uint16(l.Addr().(*net.TCPAddr).Port)
		s, err := listenUDP(family, r.port)
		if err != nil {
			return err
		}
		r.udp = append(r.udp, s)
	}
	return nil
}

func (r *Resolver) closeSockets() {
	for _, s := range r.udp {
		s.conn.Close()
	}
	for _, l := range r.tcp {
		l.Close()
	}
	r.udp, r.tcp = nil, nil
}

// Close stops the resolver. The rules must be gone by then.
func (r *Resolver) Close() {
	r.stop()
	r.closeSockets()
	if r.tracker != nil {
		r.tracker.Close()
	}
}

// Dropped returns how many queries were not passed on since the last call,
// because of overload or because the kernel didn't say where they were going.
func (r *Resolver) Dropped() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.dropped
	r.dropped = 0
	return n
}

func (r *Resolver) failed(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dropped++
	r.err = err
}

// Check sends a query as any program would and waits for it to arrive here.
func (r *Resolver) Check(ctx context.Context) error {
	name := checkName()
	arrived := make(chan struct{})
	r.checks.Store(name, arrived)
	defer r.checks.Delete(name)
	for {
		if err := sendCheck(name); err != nil {
			return err
		}
		select {
		case <-arrived:
			return nil
		case <-ctx.Done():
			r.mu.Lock()
			defer r.mu.Unlock()
			return errors.Join(errors.New("a test query did not arrive"), r.err)
		case <-time.After(time.Second):
		}
	}
}

// sendCheck uses a new port each time, in case the kernel remembers something
// else about one.
func sendCheck(name string) error {
	// This address is never reached: the redirect applies first.
	conn, err := net.Dial("udp4", "127.0.0.53:53")
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(checkQuery(name))
	return err
}

func (r *Resolver) isCheck(name string) bool {
	if c, ok := r.checks.LoadAndDelete(name); ok {
		close(c.(chan struct{}))
		return true
	}
	return false
}

func (r *Resolver) serveUDP(s *udpSocket) {
	buf := make([]byte, maxMessage)
	for {
		n, client, local, err := s.read(buf)
		if err != nil {
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue // such as an ICMP error for an earlier answer
		}
		select {
		case r.inFlight <- struct{}{}:
		default:
			r.mu.Lock()
			r.dropped++
			r.mu.Unlock()
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		go func() {
			defer func() { <-r.inFlight }()
			if answer := r.handleUDP(msg, client, local); answer != nil {
				s.write(answer, client, local)
			}
		}()
	}
}

func (r *Resolver) handleUDP(msg []byte, client, local netip.AddrPort) []byte {
	now := time.Now()
	source, server, err := r.tracker.Original("udp", client, local)
	if err != nil {
		r.failed(err)
		return nil
	}
	if server.Port() != 53 {
		return nil // sent straight to this port, not redirected
	}
	q := readQuery(msg)
	if len(q.questions) == 1 && r.isCheck(q.questions[0].name) {
		return nil
	}
	forward, answer, blocked := r.decide(msg, q)
	if forward != nil {
		if answer, err = r.forwardUDP(forward, r.upstream(server), udpTimeout); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			// The program would have seen an error at once.
			answer = q.failure()
		}
		answer = r.direct(q, server, answer)
	}
	reply := readAnswer(answer)
	if forward != nil {
		r.learn(q, reply)
	}
	r.record(now, "udp", source, server, q, reply, blocked)
	return reply.stripped(answer)
}

func (r *Resolver) forwardUDP(msg []byte, server netip.AddrPort, timeout time.Duration) ([]byte, error) {
	conn, err := netfilter.DialDNS(r.ctx, timeout, "udp", server.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, maxMessage)
	for {
		n, err := conn.Read(buf)
		var t net.Error
		if errors.As(err, &t) && t.Timeout() {
			return nil, context.DeadlineExceeded
		} else if err != nil {
			return nil, err
		}
		if n >= 2 && len(msg) >= 2 && buf[0] == msg[0] && buf[1] == msg[1] {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

func (r *Resolver) record(t time.Time, protocol string, client, server netip.AddrPort, q query, a answer, blocked bool) {
	if len(q.questions) == 0 {
		r.Log(Query{Time: t, Protocol: protocol, Client: client, Server: server, Result: a.result, Blocked: blocked})
	}
	for _, question := range q.questions {
		r.Log(Query{
			Time: t, Protocol: protocol, Client: client, Server: server,
			Name: question.name, Type: question.typ, Result: a.result, Addrs: a.addrs, Blocked: blocked,
		})
	}
}

func (r *Resolver) serveTCP(l net.Listener) {
	for {
		conn, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case r.inFlight <- struct{}{}:
		default:
			r.mu.Lock()
			r.dropped++
			r.mu.Unlock()
			conn.Close()
			continue
		}
		go func() {
			defer func() { <-r.inFlight }()
			defer conn.Close()
			r.handleTCP(conn)
		}()
	}
}

func (r *Resolver) handleTCP(conn net.Conn) {
	start := time.Now()
	source, server, err := r.tracker.Original("tcp", addrPort(conn.RemoteAddr()), addrPort(conn.LocalAddr()))
	if err != nil {
		r.failed(err)
		return
	}
	if server.Port() != 53 {
		return
	}
	up, err := r.dialer.DialContext(r.ctx, "tcp", r.upstream(server).String())
	if err != nil {
		return
	}
	defer up.Close()
	unhook := context.AfterFunc(r.ctx, func() { conn.Close(); up.Close() })
	defer unhook()

	conn.SetReadDeadline(time.Now().Add(tcpIdle))
	head := make([]byte, 2+headerSize)
	n, err := io.ReadFull(conn, head)
	if err != nil || !looksLikeQuery(head[2:]) {
		// Something else that uses port 53. Pass it on as it is.
		r.Log(Query{Time: start, Protocol: "tcp", Client: source, Server: server, Blocked: r.Strict})
		if r.Strict {
			return
		}
		up.Write(head[:n])
		netfilter.Relay(conn, up)
		return
	}
	client := io.MultiReader(bytes.NewReader(head), conn)

	var mu sync.Mutex // guards writes to conn, and waiting
	waiting := make(map[uint16]query)
	answered := make(chan struct{})
	var done atomic.Bool // the client has sent everything
	go func() {
		defer close(answered)
		defer conn.Close()
		for {
			msg, err := readFrame(up)
			if err != nil {
				return
			}
			mu.Lock()
			q := waiting[messageID(msg)]
			mu.Unlock()
			msg = r.direct(q, server, msg)
			reply := readAnswer(msg)
			mu.Lock()
			delete(waiting, messageID(msg))
			r.learn(q, reply)
			err = writeFrame(conn, reply.stripped(msg))
			left := len(waiting)
			mu.Unlock()
			r.record(start, "tcp", source, server, q, reply, false)
			if err != nil || (left == 0 && done.Load()) {
				return
			}
		}
	}()
	for {
		conn.SetReadDeadline(time.Now().Add(tcpIdle))
		msg, err := readFrame(client)
		if err != nil {
			break
		}
		q := readQuery(msg)
		mu.Lock()
		if forward, answer, blocked := r.decide(msg, q); forward == nil {
			r.record(start, "tcp", source, server, q, readAnswer(answer), blocked)
			if answer == nil {
				err = errors.New("the query can't be read")
			} else {
				err = writeFrame(conn, answer)
			}
		} else {
			waiting[messageID(msg)] = q
			err = writeFrame(up, forward)
		}
		mu.Unlock()
		if err != nil {
			break
		}
	}
	// A client may stop sending before it has read every answer.
	up.SetReadDeadline(time.Now().Add(udpTimeout))
	done.Store(true)
	mu.Lock()
	left := len(waiting)
	mu.Unlock()
	if left == 0 {
		up.Close()
	}
	<-answered
	for _, q := range waiting {
		r.record(start, "tcp", source, server, q, answer{}, false)
	}
}

func readFrame(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeFrame(w io.Writer, msg []byte) error {
	out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(msg)), uint16(len(msg)))
	_, err := w.Write(append(out, msg...))
	return err
}

func addrPort(a net.Addr) netip.AddrPort {
	if t, ok := a.(*net.TCPAddr); ok {
		p := t.AddrPort()
		return netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
	}
	return netip.AddrPort{}
}
