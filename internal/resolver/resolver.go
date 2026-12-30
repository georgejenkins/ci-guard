// Package resolver records a VM's DNS lookups. The kernel hands it every query
// to port 53, from the VM and its containers. It passes each one on to the
// server that the program chose, so programs keep working as before.
//
// The rules that redirect queries belong to this process. If it dies, the
// kernel removes them and lookups go straight to their servers again.
package resolver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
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
}

const (
	// mark is set on this process's own queries, so that they aren't
	// redirected back to it. Setting one needs root.
	mark = 0x63696764

	maxInFlight = 2000
	udpTimeout  = 10 * time.Second
	tcpIdle     = 2 * time.Minute
	maxMessage  = 64 << 10
)

// Resolver answers redirected queries.
type Resolver struct {
	log      func(Query)
	tracker  *tracker
	udp      []*udpSocket
	tcp      []net.Listener
	port     uint16
	rules    io.Closer
	inFlight chan struct{}
	dialer   net.Dialer

	stop   context.CancelFunc
	ctx    context.Context
	checks sync.Map // name -> chan struct{}

	mu      sync.Mutex
	dropped int
	err     error // the last failure to find where a query was going
}

// Dialer connects without going through the resolver.
func Dialer() *net.Dialer {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: setMark}
	d.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialOwn(ctx, 5*time.Second, network, address)
	}}
	return d
}

// dialOwn connects to a DNS server without going through the resolver.
//
// The kernel remembers for up to two minutes that a UDP port's queries weren't
// redirected. A program that got the same port next would bypass the resolver,
// so this uses ports that programs aren't given.
func dialOwn(ctx context.Context, timeout time.Duration, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout, Control: setMark}
	if first, count := ownPorts(); strings.HasPrefix(network, "udp") && count > 0 {
		for range 20 {
			d.LocalAddr = &net.UDPAddr{Port: first + rand.IntN(count)}
			conn, err := d.DialContext(ctx, network, address)
			if !errors.Is(err, unix.EADDRINUSE) {
				return conn, err
			}
		}
		d.LocalAddr = nil
	}
	return d.DialContext(ctx, network, address)
}

// ownPorts returns a range of ports that the kernel doesn't give to programs.
// It avoids low ports, because services use many of them.
var ownPorts = sync.OnceValues(func() (first, count int) {
	const lowest, enough = 20000, 1000
	var low, high int
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return 0, 0
	}
	if _, err := fmt.Sscan(string(data), &low, &high); err != nil {
		return 0, 0
	}
	first, count = lowest, low-lowest
	if above := 65535 - high; above > count {
		first, count = high+1, above
	}
	if count < enough {
		return 0, 0
	}
	return first, count
})

func setMark(_, _ string, c syscall.RawConn) error {
	var err error
	ctlErr := c.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
	})
	return errors.Join(ctlErr, err)
}

// Start opens the resolver and redirects the VM's queries to it. log is called
// once for each query, after its answer.
func Start(log func(Query)) (*Resolver, error) {
	ctx, stop := context.WithCancel(context.Background())
	r := &Resolver{
		log:      log,
		inFlight: make(chan struct{}, maxInFlight),
		dialer:   net.Dialer{Timeout: udpTimeout, Control: setMark},
		ctx:      ctx,
		stop:     stop,
	}
	if err := r.start(); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

func (r *Resolver) start() error {
	var err error
	if r.tracker, err = newTracker(); err != nil {
		return fmt.Errorf("opening the kernel's connection table: %w", err)
	}
	if err := r.listen(); err != nil {
		return err
	}
	for _, s := range r.udp {
		go r.serveUDP(s)
	}
	for _, l := range r.tcp {
		go r.serveTCP(l)
	}
	if r.rules, err = redirect(r.port, len(r.udp) == 2); err != nil {
		return fmt.Errorf("redirecting DNS queries: %w", err)
	}
	if err := Forget(); err != nil {
		return fmt.Errorf("clearing the kernel's connection table: %w", err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	return r.Check(ctx)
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

// Close removes the redirect and stops.
func (r *Resolver) Close() {
	if r.rules != nil {
		r.rules.Close()
		Forget()
	}
	r.stop()
	r.closeSockets()
	if r.tracker != nil {
		r.tracker.Close()
	}
}

// Dropped returns how many queries were not passed on, because of overload or
// because the kernel didn't say where they were going.
func (r *Resolver) Dropped() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dropped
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
	source, server, err := r.tracker.original("udp", client, local)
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
	answer := q.local()
	if answer == nil {
		if answer, err = r.forwardUDP(msg, server); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			// The program would have seen an error at once.
			answer = q.failure()
		}
	}
	reply := readAnswer(answer)
	r.record(now, "udp", source, server, q, reply)
	return reply.stripped(answer)
}

func (r *Resolver) forwardUDP(msg []byte, server netip.AddrPort) ([]byte, error) {
	conn, err := dialOwn(r.ctx, udpTimeout, "udp", server.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(udpTimeout))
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

func (r *Resolver) record(t time.Time, protocol string, client, server netip.AddrPort, q query, a answer) {
	if len(q.questions) == 0 {
		r.log(Query{Time: t, Protocol: protocol, Client: client, Server: server, Result: a.result})
	}
	for _, question := range q.questions {
		r.log(Query{
			Time: t, Protocol: protocol, Client: client, Server: server,
			Name: question.name, Type: question.typ, Result: a.result, Addrs: a.addrs,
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
	source, server, err := r.tracker.original("tcp", addrPort(conn.RemoteAddr()), addrPort(conn.LocalAddr()))
	if err != nil {
		r.failed(err)
		return
	}
	if server.Port() != 53 {
		return
	}
	up, err := r.dialer.DialContext(r.ctx, "tcp", server.String())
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
		r.log(Query{Time: start, Protocol: "tcp", Client: source, Server: server})
		up.Write(head[:n])
		relay(conn, up)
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
			delete(waiting, messageID(msg))
			reply := readAnswer(msg)
			err = writeFrame(conn, reply.stripped(msg))
			left := len(waiting)
			mu.Unlock()
			r.record(start, "tcp", source, server, q, reply)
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
		if answer := q.local(); answer != nil {
			err = writeFrame(conn, answer)
			r.record(start, "tcp", source, server, q, readAnswer(answer))
		} else {
			waiting[messageID(msg)] = q
			err = writeFrame(up, msg)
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
		r.record(start, "tcp", source, server, q, answer{})
	}
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if c, ok := dst.(*net.TCPConn); ok {
			c.CloseWrite()
		}
		done <- struct{}{}
	}
	a.SetDeadline(time.Time{})
	go pipe(a, b)
	go pipe(b, a)
	<-done
	<-done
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
