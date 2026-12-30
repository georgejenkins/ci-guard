package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/georgejenkins/musical-spork/internal/gateway"
	"github.com/georgejenkins/musical-spork/internal/monitor"
	"github.com/georgejenkins/musical-spork/internal/redact"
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
	bin := filepath.Join(Dir, agentUnit)
	args := []string{
		"--unit=" + gatewayUnit, "--collect", "--service-type=notify", "--description=ci-guard gateway",
		// It handles hostile traffic, so it isn't root and can only change the
		// network.
		"--property=DynamicUser=yes", "--property=AmbientCapabilities=CAP_NET_ADMIN", "--property=CapabilityBoundingSet=CAP_NET_ADMIN",
		"--property=NoNewPrivileges=yes", "--property=ProtectHome=yes", "--property=PrivateDevices=yes", "--property=RestrictNamespaces=yes",
		"--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "--property=MemoryDenyWriteExecute=yes",
		"--property=RuntimeDirectory=" + gatewayUnit, "--property=RuntimeDirectoryMode=0700",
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
	l, err := net.Listen("unix", gatewaySocket)
	if err != nil {
		return err
	}
	return gateway.Run(ctx, c, l, func() {
		if err := gateway.Notify(); err != nil {
			fmt.Fprintln(os.Stderr, "telling systemd:", err)
		}
	}, os.Stderr)
}

// events reads what the gateway saw.
type events struct {
	handle func(gateway.Event)

	mu      sync.Mutex
	conn    net.Conn // nil while there is no connection
	waiting map[string]chan struct{}
	last    int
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
	defer func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.conn = nil
		for _, ch := range e.waiting {
			close(ch)
		}
		e.waiting = nil
	}()
	for dec := json.NewDecoder(bufio.NewReader(conn)); ; {
		var ev gateway.Event
		if err := dec.Decode(&ev); err != nil {
			return err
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

// record sends what the gateway saw to a monitor.
func record(m *monitor.Monitor) func(gateway.Event) {
	// Programs such as sudo look up the VM's own name. That stays on the VM.
	self, _ := os.Hostname()
	return func(e gateway.Event) {
		switch {
		case e.Lookup != nil:
			q := e.Lookup
			if strings.EqualFold(q.Name, self) {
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
			})
		case e.Packet != nil:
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
		at := time.Now().UTC().Format("15:04:05 UTC")
		fmt.Fprintln(a.log, "gateway:", err)
		if !a.isEnforced() {
			a.problem(fmt.Sprintf("DNS lookups were no longer recorded from %s, and nothing was blocked from then on.", at))
			return
		}
		a.problem(fmt.Sprintf("The gateway stopped at %s. The network stays closed whenever it isn't running.", at))
		for ctx.Err() == nil {
			if _, err := os.Stat(gatewaySocket); err == nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
}
