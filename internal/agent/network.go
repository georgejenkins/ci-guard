package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/georgejenkins/ci-guard/internal/gateway"
	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/redact"
	"github.com/georgejenkins/ci-guard/internal/resolver"
)

// The gateway is a service of its own, so that filtering goes on if the agent
// stops.
const (
	gatewayUnit   = "ci-guard-gateway"
	gatewayDir    = "/run/" + gatewayUnit
	gatewaySocket = gatewayDir + "/events.sock"
	// gatewayConfig holds the policy and the job's private key. Only root can
	// read it. The gateway reads it again if it has to restart.
	gatewayConfig = RunDir + "/gateway.json"
	credential    = "config"
	// gatewayState is kept when the gateway restarts, and closedFile in it says
	// that the network has to stay closed.
	gatewayState = "/var/lib/" + gatewayUnit
	closedFile   = "closed"
)

// startGateway starts the gateway and waits until its rules are in place.
func startGateway(ctx context.Context, c *gateway.Config, enforce bool) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	os.Remove(gatewayConfig)
	if err := os.WriteFile(gatewayConfig, data, 0o600); err != nil {
		return err
	}
	os.Remove(filepath.Join(gatewayState, closedFile)) // from an earlier job
	bin := filepath.Join(Dir, agentUnit)
	args := []string{
		"--unit=" + gatewayUnit, "--collect", "--service-type=notify", "--description=ci-guard gateway",
		// It handles hostile traffic, so it isn't root and can only change the
		// network.
		"--property=DynamicUser=yes", "--property=AmbientCapabilities=CAP_NET_ADMIN", "--property=CapabilityBoundingSet=CAP_NET_ADMIN",
		"--property=NoNewPrivileges=yes", "--property=ProtectHome=yes", "--property=PrivateDevices=yes", "--property=RestrictNamespaces=yes",
		"--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "--property=MemoryDenyWriteExecute=yes",
		// With CAP_NET_ADMIN it could otherwise change the network's settings in
		// /proc/sys. Calls that no service needs fail, such as those that mount.
		"--property=ProtectKernelTunables=yes", "--property=SystemCallArchitectures=native",
		"--property=SystemCallFilter=@system-service", "--property=SystemCallErrorNumber=EPERM",
		"--property=RuntimeDirectory=" + gatewayUnit, "--property=RuntimeDirectoryMode=0700", "--property=StateDirectory=" + gatewayUnit, "--property=StateDirectoryMode=0700",
		"--property=LoadCredential=" + credential + ":" + gatewayConfig,
		"--property=LimitNOFILE=65536", "--property=OOMScoreAdjust=-900", "--property=TimeoutStartSec=60",
	}
	if enforce {
		args = append(args, "--property=Restart=always", "--property=RestartSec=200ms", "--property=StartLimitIntervalSec=0",
			// This makes the VM's own resolver forget the names that it knows.
			// The gateway has to see which of them are aliases for others.
			"--property=ExecStartPost=+-/usr/bin/systemctl kill --signal=USR2 systemd-resolved.service")
	} else {
		// The kernel removes the rules with the process. This clears what it
		// remembers about connections, even if the gateway is killed.
		args = append(args, "--property=ExecStopPost=+"+bin+" cleanup")
	}
	out, err := exec.CommandContext(ctx, "systemd-run", append(args, bin, "gateway")...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("starting the gateway: %w: %s\n%s", err, bytes.TrimSpace(out), lastLogs(gatewayUnit))
	}
	return nil
}

// RunGateway is the gateway's own process.
func RunGateway(ctx context.Context) error {
	data, err := os.ReadFile(filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), credential))
	if err != nil {
		return err
	}
	c := new(gateway.Config)
	if err := json.Unmarshal(data, c); err != nil {
		return err
	}
	closed := filepath.Join(os.Getenv("STATE_DIRECTORY"), closedFile)
	if _, err := os.Stat(closed); !errors.Is(err, fs.ErrNotExist) {
		c = c.Closed()
	}
	l, err := net.Listen("unix", gatewaySocket)
	if err != nil {
		return err
	}
	err = gateway.Run(ctx, c, l, func() {
		if err := gateway.Notify(); err != nil {
			fmt.Fprintln(os.Stderr, "telling systemd:", err)
		}
	}, os.Stderr)
	if errors.Is(err, gateway.ErrQuiet) || errors.Is(err, gateway.ErrStopped) {
		// systemd starts it again. That also ends every open connection.
		err = errors.Join(err, os.WriteFile(closed, nil, 0o600))
	}
	return err
}

// events reads what the gateway saw.
type events struct {
	// ready is closed once handle is set. Until then the gateway keeps what it
	// sees. It has to hear from the agent before that, or it closes the network.
	ready  chan struct{}
	handle func(gateway.Event)
	// trusts answers the gateway's questions.
	trusts func(client, server netip.AddrPort) bool

	mu      sync.Mutex
	conn    net.Conn // nil while there is no connection
	waiting map[string]chan struct{}
	last    int
	shut    bool // the network has to close
}

var errNoGateway = errors.New("the gateway isn't running")

// read passes on events until the connection breaks.
func (e *events) read(ctx context.Context, socket string) error {
	conn, err := new(net.Dialer).DialContext(ctx, "unix", socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	e.mu.Lock()
	e.conn, e.waiting = conn, make(map[string]chan struct{})
	e.mu.Unlock()
	e.beat()
	defer func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.conn = nil
		for _, ch := range e.waiting {
			close(ch)
		}
		e.waiting = nil
	}()
	select {
	case <-e.ready:
	case <-ctx.Done():
		return ctx.Err()
	}
	questions := make(chan *gateway.Question, 100)
	defer close(questions)
	go func() {
		for q := range questions {
			e.say(q.Answer(e.trusts(q.Client, q.Server)))
		}
	}()
	for dec := json.NewDecoder(bufio.NewReader(conn)); ; {
		var ev gateway.Event
		if err := dec.Decode(&ev); err != nil {
			return err
		}
		if q := ev.Question; q != nil {
			select {
			case questions <- q:
			default:
				e.say(q.Answer(false))
			}
			continue
		}
		if ev.Sync == "" {
			e.handle(ev)
			continue
		}
		e.mu.Lock()
		if ch := e.waiting[ev.Sync]; ch != nil {
			delete(e.waiting, ev.Sync)
			ch <- struct{}{}
		}
		e.mu.Unlock()
	}
}

// sync waits until everything that the gateway saw so far was handled.
func (e *events) sync(ctx context.Context) error {
	e.mu.Lock()
	if e.conn == nil {
		e.mu.Unlock()
		return errNoGateway
	}
	e.last++
	id, ch := strconv.Itoa(e.last), make(chan struct{}, 1)
	e.waiting[id] = ch
	_, err := fmt.Fprintln(e.conn, id)
	e.mu.Unlock()
	if err != nil {
		return err
	}
	select {
	case _, ok := <-ch:
		if !ok {
			return errNoGateway
		}
		return nil
	case <-ctx.Done():
		return errors.New("the gateway didn't answer in time")
	}
}

// beat tells the gateway that the job is still being watched, or that the
// network has to close.
func (e *events) beat() {
	e.mu.Lock()
	line := gateway.Alive
	if e.shut {
		line = gateway.Close
	}
	e.mu.Unlock()
	e.say(line)
}

// say sends a line to the gateway if there is a connection.
func (e *events) say(line string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.conn != nil {
		fmt.Fprintln(e.conn, line)
	}
}

// closeNetwork closes the network for the rest of the job.
func (e *events) closeNetwork() {
	e.mu.Lock()
	e.shut = true
	e.mu.Unlock()
	e.beat()
}

// sayAlive goes on until the setup fails or monitoring stops. The gateway then closes the network.
func (a *agent) sayAlive(ctx context.Context) {
	tick := time.NewTicker(gateway.AliveInterval)
	defer tick.Stop()
	for !a.stopped.Load() && a.getHealth().State != StateFailed {
		a.events.beat()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// probe is an address that belongs to nobody.
var probe = netip.MustParseAddrPort("192.0.2.254:9")

// checkFirewall makes sure that a packet that isn't allowed is refused.
func (a *agent) checkFirewall(ctx context.Context) error {
	if !a.isEnforced() {
		return nil
	}
	var err error
	for range 3 {
		// The gateway may be starting again.
		if err = tryProbe(ctx); err == nil {
			return nil
		}
	}
	return err
}

func tryProbe(ctx context.Context) error {
	conn, err := new(net.Dialer).DialContext(ctx, "udp", probe.String())
	if err != nil {
		return nil // there is no way out at all
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ci-guard")); err != nil {
		return nil
	}
	_, err = conn.Read(make([]byte, 1))
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		return errors.New("a packet to a closed port wasn't refused")
	}
	return nil
}

// record sends what the gateway saw to a monitor.
func record(m *monitor.Monitor) func(gateway.Event) {
	own := resolver.OwnNames()
	return func(e gateway.Event) {
		switch {
		case e.Lookup != nil:
			q := e.Lookup
			if own(q.Name) {
				return
			}
			m.Lookup(monitor.Lookup{
				Time:    q.Time,
				Flow:    monitor.Flow{Protocol: q.Protocol, Client: q.Client, Server: q.Server},
				Name:    redact.Hostname(q.Name),
				Type:    q.Type,
				Result:  q.Result,
				Addrs:   q.Addrs,
				Blocked: q.Blocked,
			})
		case e.Request != nil:
			r := e.Request
			m.Request(monitor.Request{
				Time:    r.Time,
				Opened:  r.Opened,
				Flow:    monitor.Flow{Protocol: "tcp", Client: r.Client, Server: r.Server},
				Host:    redact.Hostname(r.Host),
				Method:  redact.Text(r.Method),
				Path:    redact.Text(r.Path),
				Blocked: r.Blocked,
				Reason:  redact.Text(r.Reason),
				Unread:  r.Unread,
			})
		case e.Packet != nil && e.Packet.Server != probe:
			m.Refuse(monitor.Refused{Time: e.Packet.Time, Protocol: e.Packet.Protocol, Server: e.Packet.Server})
		case e.Lost != "":
			m.Gap(e.Lost)
		}
	}
}

// followGateway records what the gateway sees until ctx ends.
func (a *agent) followGateway(ctx context.Context) {
	for {
		err := a.events.read(ctx, gatewaySocket)
		if ctx.Err() != nil {
			return
		}
		// They stop at the same time when the VM shuts down.
		at := now()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
		switch {
		case !a.isEnforced():
			a.tampered(fmt.Sprintf("DNS lookups were no longer recorded from %s, and nothing was blocked from then on.", at), "the gateway stopped", err)
			return
		case a.getHealth().Stopped != "": // it closed the network
		case a.stopped.Load():
			a.problem(fmt.Sprintf("The network was closed at %s, because monitoring had stopped.", at))
		default:
			a.tampered(fmt.Sprintf("The gateway stopped at %s. The network stays closed whenever it isn't running.", at), "the gateway stopped", err)
		}
		for ctx.Err() == nil {
			if _, err := os.Stat(gatewaySocket); err == nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
}
