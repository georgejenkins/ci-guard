// Package gateway filters a VM's network. It runs as its own service, so that
// filtering goes on if the agent is killed.
package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/netfilter"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/resolver"
)

// Config is what the gateway enforces. It never changes while it runs.
type Config struct {
	// Policy is nil if the job has none. The gateway then only records DNS
	// lookups.
	Policy *policy.Effective `json:"policy"`
	// Authority is needed in enforce mode, and in monitor mode to read requests.
	Authority *Authority `json:"authority"`
	// Cgroup is the control group of the job's steps, and Addresses are those
	// of the container that they run in, if any. Only their encrypted requests
	// are read in monitor mode, because only they were given the authority's
	// certificate.
	Cgroup    uint64       `json:"cgroup,omitempty"`
	Addresses []netip.Addr `json:"addresses,omitempty"`
	// Interface connects to the image builder, or is empty.
	Interface string `json:"interface"`
	// Containers means that the job may run containers.
	Containers bool `json:"containers"`

	closed bool
	tick   time.Duration // for tests
}

// Closed returns what is left once nothing watches the job any more. The GitHub
// runner can still report that the job failed, but nothing else works.
func (c *Config) Closed() *Config {
	p := policy.StrictDefault().WithRepository("")
	p.RunnerHosts, p.Blocklist = c.Policy.RunnerHosts, c.Policy.Blocklist
	return &Config{Policy: &p, Authority: c.Authority, closed: true, tick: c.tick}
}

func (c *Config) enforce() bool { return c.Policy != nil && c.Policy.Mode == policy.ModeEnforce }

// reads reports whether encrypted requests are read in monitor mode.
func (c *Config) reads() bool {
	return c.Policy != nil && !c.enforce() && c.Policy.TLSVisibility != policy.VisibilityOff && c.Authority != nil
}

// Event is one thing that the gateway saw. Only one field is set.
type Event struct {
	Lookup  *resolver.Query `json:"lookup,omitempty"`
	Request *Request        `json:"request,omitempty"`
	Packet  *Packet         `json:"packet,omitempty"`
	// Question has to be answered by the reader.
	Question *Question `json:"question,omitempty"`
	// Lost says what is missing from the events.
	Lost string `json:"lost,omitempty"`
	// Sync answers a line that the reader sent. Everything that happened
	// before that line has been sent by then.
	Sync string `json:"sync,omitempty"`
}

// Question asks whether the Java program that opened a connection accepts the
// authority's certificates. The gateway can't look into other programs itself.
type Question struct {
	ID     int            `json:"id"`
	Client netip.AddrPort `json:"client"`
	Server netip.AddrPort `json:"server"`
}

// Answer returns the line to send back.
func (q *Question) Answer(yes bool) string { return fmt.Sprintf("%s%d %t", answer, q.ID, yes) }

const (
	answer = "answer "
	// answerTimeout is how long a connection waits for an answer.
	answerTimeout = 2 * time.Second
)

// Packet is a packet that was refused because it goes neither to the resolver
// nor to the proxy.
type Packet struct {
	Time time.Time `json:"time"`
	netfilter.Packet
}

const (
	checkInterval = 10 * time.Second
	// A busy VM can delay a check by several seconds.
	checkTimeout = 30 * time.Second
	// maxEvents are kept until the agent has read them.
	maxEvents = 200000

	// Alive is the line that the reader sends while it still watches the job,
	// and AliveInterval how often.
	Alive         = "alive"
	AliveInterval = checkInterval
	// Close is the line that the reader sends to close the network.
	Close = "close"
	// maxQuiet is how many checks in a row have to find no such line. The
	// network then closes 30 to 40 seconds after the last one.
	maxQuiet = 3
)

// ErrQuiet means that nothing watches the job any more, so that its network has
// to be closed.
var ErrQuiet = errors.New("the agent stopped answering")

// ErrStopped means that the network has to be closed because the agent stopped
// the job.
var ErrStopped = errors.New("the agent stopped the job")

type gateway struct {
	config   *Config
	log      io.Writer
	resolver *resolver.Resolver
	proxy    *proxy
	packets  *netfilter.Log
	rules    io.Closer

	alive atomic.Int64  // how often the reader said so
	shut  chan struct{} // holds a value once the reader wants the network closed

	mu     sync.Mutex
	events []Event
	lost   int
	wake   chan struct{} // holds a value while there may be events
	// watched says that there is a reader, and questions are those without an
	// answer so far.
	watched   bool
	questions map[string]chan bool
	asked     int
}

// Run filters until ctx ends or something stops working. ready is called once
// the filter is in place. Events go to whoever connects to l.
func Run(ctx context.Context, c *Config, l net.Listener, ready func(), log io.Writer) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	g := &gateway{config: c, log: log, wake: make(chan struct{}, 1), shut: make(chan struct{}, 1), questions: make(map[string]chan bool)}
	defer g.close()
	if err := g.start(ctx); err != nil {
		if c.enforce() && g.rules == nil {
			// Nothing listens on this port, so the VM has no network.
			closed, closeErr := netfilter.Apply(netfilter.Rules{DNS: 1, Proxy: 1, Enforce: true})
			g.rules = closed
			err = errors.Join(err, closeErr)
		}
		return err
	}
	go g.serve(ctx, l)
	ready()
	interval := checkInterval
	if c.tick > 0 {
		interval = c.tick
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	// This counts checks rather than time, because a VM can stand still.
	quiet, heard := 0, int64(0)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-g.shut:
			if c.enforce() && !c.closed {
				return ErrStopped
			}
			continue
		case <-tick.C:
		}
		if n := g.alive.Load(); n > heard {
			quiet, heard = 0, n
		} else {
			quiet++
		}
		if c.enforce() && !c.closed && (quiet >= maxQuiet) {
			return ErrQuiet
		}
		if err := g.check(ctx, checkTimeout); err != nil && ctx.Err() == nil {
			return err
		}
	}
}

func (g *gateway) start(ctx context.Context) error {
	c := g.config
	o := resolver.Options{Log: func(q resolver.Query) { g.add(Event{Lookup: &q}) }, Strict: c.enforce(), Direct: c.reads()}
	if c.Policy != nil {
		own := resolver.OwnNames()
		o.Blocked = func(name string) bool {
			if !c.enforce() {
				return c.Policy.Blocks(name)
			}
			return !c.Policy.AllowsHost(name) && !own(name)
		}
		if c.enforce() {
			o.Alias = func(name string) bool { return !c.Policy.Blocks(name) }
		}
	}
	var err error
	if g.resolver, err = resolver.New(o); err != nil {
		return fmt.Errorf("starting the resolver: %w", err)
	}
	r := netfilter.Rules{DNS: g.resolver.Port(), Interface: c.Interface, Containers: c.Containers, Enforce: c.enforce()}
	// Without anything to block or read, connections are best left alone.
	if c.enforce() || c.reads() || (c.Policy != nil && len(c.Policy.Blocklist) > 0) {
		if g.proxy, err = newProxy(c, func(r Request) { g.add(Event{Request: &r}) }, g.ask); err != nil {
			return fmt.Errorf("starting the proxy: %w", err)
		}
		r.Proxy = g.proxy.port
	}
	if c.enforce() {
		if g.packets, err = netfilter.OpenLog(); err != nil {
			return fmt.Errorf("opening the firewall's log: %w", err)
		}
		go g.readPackets()
	}
	if g.rules, err = netfilter.Apply(r); err != nil {
		return fmt.Errorf("setting the firewall's rules: %w", err)
	}
	if err := netfilter.Forget(); err != nil {
		return fmt.Errorf("clearing the kernel's connection table: %w", err)
	}
	return g.check(ctx, checkTimeout)
}

func (g *gateway) check(ctx context.Context, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	if err := g.resolver.Check(ctx); err != nil {
		return err
	}
	if g.proxy != nil {
		return g.proxy.Check(ctx)
	}
	return nil
}

func (g *gateway) close() {
	if g.rules != nil {
		g.rules.Close()
		netfilter.Forget()
	}
	if g.packets != nil {
		g.packets.Close()
	}
	if g.proxy != nil {
		g.proxy.close()
	}
	if g.resolver != nil {
		g.resolver.Close()
	}
}

func (g *gateway) readPackets() {
	for {
		list, err := g.packets.Read()
		if err != nil {
			return
		}
		now := time.Now()
		for _, p := range list {
			g.add(Event{Packet: &Packet{now, p}})
		}
	}
}

func (g *gateway) add(e Event) {
	g.mu.Lock()
	if len(g.events) < maxEvents {
		g.events = append(g.events, e)
	} else {
		g.lost++
	}
	g.mu.Unlock()
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

// ask asks the reader about a connection. Without an answer, it is no.
func (g *gateway) ask(client, server netip.AddrPort) bool {
	ch := make(chan bool, 1)
	g.mu.Lock()
	if !g.watched {
		g.mu.Unlock()
		return false
	}
	g.asked++
	q := &Question{ID: g.asked, Client: client, Server: server}
	yes, no := q.Answer(true), q.Answer(false)
	g.questions[yes], g.questions[no] = ch, ch
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		delete(g.questions, yes)
		delete(g.questions, no)
	}()
	g.add(Event{Question: q})
	select {
	case got := <-ch:
		return got
	case <-time.After(answerTimeout):
		return false
	}
}

// answered takes an answer from the reader.
func (g *gateway) answered(line string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if ch := g.questions[line]; ch != nil {
		select {
		case ch <- strings.HasSuffix(line, " true"):
		default:
		}
	}
}

func (g *gateway) watch(on bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.watched = on
}

// take returns the events so far, with a note about any that are missing.
func (g *gateway) take() []Event {
	dropped := g.resolver.Dropped()
	if g.proxy != nil {
		dropped += int(g.proxy.dropped.Swap(0))
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	events, lost := g.events, g.lost
	g.events, g.lost = nil, 0
	var notes []Event
	if dropped > 0 {
		notes = append(notes, Event{Lost: "Some DNS lookups or connections got no answer, because the gateway was overloaded."})
	}
	if lost > 0 {
		notes = append(notes, Event{Lost: fmt.Sprintf("The gateway couldn't keep %d network events.", lost)})
	}
	return append(notes, events...)
}

// serve sends events to one reader at a time.
func (g *gateway) serve(ctx context.Context, l net.Listener) {
	unhook := context.AfterFunc(ctx, func() { l.Close() })
	defer unhook()
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		g.stream(ctx, c)
	}
}

func (g *gateway) stream(ctx context.Context, c net.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	unhook := context.AfterFunc(ctx, func() { c.Close() })
	defer unhook()
	g.watch(true)
	defer g.watch(false)
	go func() {
		defer cancel()
		for lines := bufio.NewScanner(c); lines.Scan(); {
			switch line := lines.Text(); line {
			case Alive:
				g.alive.Add(1)
			case Close:
				select {
				case g.shut <- struct{}{}:
				default:
				}
			default:
				if strings.HasPrefix(line, answer) {
					g.answered(line)
				} else {
					g.add(Event{Sync: line})
				}
			}
		}
	}()
	w := bufio.NewWriter(c)
	enc := json.NewEncoder(w)
	for {
		for _, e := range g.take() {
			if enc.Encode(e) != nil {
				return
			}
		}
		if w.Flush() != nil {
			return
		}
		select {
		case <-g.wake:
		case <-ctx.Done():
			return
		}
	}
}

// Notify tells the service manager that the service is ready.
func Notify() error {
	name := os.Getenv("NOTIFY_SOCKET")
	if name == "" {
		return nil
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Sendto(fd, []byte("READY=1"), 0, &unix.SockaddrUnix{Name: name})
}
