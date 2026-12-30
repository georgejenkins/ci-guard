// Package agent watches a job on a GitHub-hosted runner. It runs as root,
// outside the job's own processes, and only observes.
package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/georgejenkins/musical-spork/internal/monitor"
	"github.com/georgejenkins/musical-spork/internal/redact"
	"github.com/georgejenkins/musical-spork/internal/resolver"
	"github.com/georgejenkins/musical-spork/internal/runnerlog"
	"github.com/georgejenkins/musical-spork/internal/tetragon"
)

const (
	// Dir holds the installed programs, and RunDir the sockets. Only root can
	// write to either.
	Dir    = "/opt/ci-guard"
	RunDir = "/run/ci-guard"
	// Socket serves health and the report. Any process may read it; nothing
	// can change the agent through it.
	Socket = RunDir + "/agent.sock"

	dockerSocket = "/var/run/docker.sock"

	healthInterval = 10 * time.Second
	// A busy VM can delay events by several seconds.
	healthTimeout = 30 * time.Second
	reportTimeout = 15 * time.Second
)

// Health is the agent's own state.
type Health struct {
	Healthy  bool      `json:"healthy"`
	Started  time.Time `json:"started"`
	Tetragon string    `json:"tetragon"`
	Problems []string  `json:"problems"`
	// Policy is null if the job has none.
	Policy *monitor.ReportPolicy `json:"policy"`
}

type agent struct {
	log        io.Writer
	monitor    *monitor.Monitor
	tetragon   *tetragon.Tetragon
	started    time.Time
	canary     chan struct{}
	canaryBusy chan struct{} // holds one value while a test event is awaited
	stopped    atomic.Bool   // events no longer arrive
	// key is the private half of the key that the job's policy is bound to.
	// It is nil if the policy server was not used.
	key ed25519.PrivateKey

	mu       sync.Mutex
	problems []string
	policy   *monitor.ReportPolicy
	resolver *resolver.Resolver // nil if lookups aren't recorded
}

// Run watches the job until ctx ends.
func Run(ctx context.Context, log io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := os.MkdirAll(RunDir, 0o755); err != nil {
		return err
	}

	r, err := findRunner("/proc")
	if err != nil {
		return err
	}
	workerLog, err := os.Open(r.log)
	if err != nil {
		return err
	}
	defer workerLog.Close()
	steps := runnerlog.New()

	// This can take a while, so do it while Tetragon starts.
	id, err := takeIdentity(identityFile)
	if err != nil {
		return err
	}
	type result struct {
		policy *boundPolicy
		key    ed25519.PrivateKey
	}
	bound := make(chan result, 1)
	go func() {
		p, key := getPolicy(ctx, id, bindClient(), bindLimit)
		bound <- result{p, key}
	}()

	startCtx, stopStart := context.WithTimeout(ctx, 2*time.Minute)
	defer stopStart()
	tg, err := tetragon.Start(startCtx, filepath.Join(Dir, "tetragon"), RunDir, log)
	if err != nil {
		return err
	}
	defer tg.Stop()

	a := &agent{log: log, tetragon: tg, canary: make(chan struct{}, 1), canaryBusy: make(chan struct{}, 1)}
	stream, err := tg.Subscribe(ctx)
	if err != nil {
		return err
	}
	if err := tg.LoadPolicies(startCtx, r.root); err != nil {
		return err
	}
	a.started = time.Now()
	a.monitor = monitor.New(steps, a.started, r.pids)

	h := &tetragon.Handler{
		Monitor: a.monitor,
		Self:    []int{os.Getpid(), tg.PID()},
		Runner:  r.pids,
		Canary: func() {
			select {
			case a.canary <- struct{}{}:
			default:
			}
		},
	}
	go func() {
		for {
			ev, err := stream.Recv()
			if err != nil {
				if ctx.Err() == nil {
					a.stopped.Store(true)
					a.problem("Tetragon's event stream ended, so later activity is missing.")
					fmt.Fprintln(log, "event stream:", err)
				}
				return
			}
			h.Handle(ev)
		}
	}()
	go func() {
		if err := runnerlog.Tail(ctx, workerLog, steps); err != nil {
			a.problem("Reading the runner's log failed, so later steps are missing.")
			fmt.Fprintln(log, "runner log:", err)
		}
	}()
	a.watchDocker(ctx)

	if err := a.sendCanary(startCtx); err != nil {
		return fmt.Errorf("no events arrive from Tetragon: %w", err)
	}
	a.startResolver()
	defer a.stopResolver()
	select {
	case b := <-bound:
		a.key = b.key
		a.setPolicy(b.policy)
	case <-ctx.Done():
		return nil
	}
	go a.checkHealth(ctx)
	go a.checkResolver(ctx)
	return a.serve(ctx)
}

func (a *agent) setPolicy(b *boundPolicy) {
	if b.policy != nil {
		a.monitor.SetPolicy(b.report, b.policy.AllowsHost)
		a.mu.Lock()
		a.policy = &b.report
		a.mu.Unlock()
	}
	if b.problem != "" {
		a.problem(b.problem)
	}
}

// startResolver begins to record DNS lookups. Without it the rest of the
// report is still useful, so a failure is only a gap.
func (a *agent) startResolver() {
	// Programs such as sudo look up the VM's own name. That stays on the VM.
	self, _ := os.Hostname()
	r, err := resolver.Start(func(q resolver.Query) {
		if strings.EqualFold(q.Name, self) {
			return
		}
		a.monitor.Lookup(monitor.Lookup{
			Time:   q.Time,
			Flow:   monitor.Flow{Protocol: q.Protocol, Client: q.Client, Server: q.Server},
			Name:   redact.Hostname(q.Name),
			Type:   q.Type,
			Result: q.Result,
			Addrs:  q.Addrs,
		})
	})
	if err != nil {
		a.problem("DNS lookups are not recorded, because the resolver didn't start.")
		fmt.Fprintln(a.log, "resolver:", err)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.resolver = r
}

// stopResolver sends lookups straight to their servers again.
func (a *agent) stopResolver() {
	a.mu.Lock()
	r := a.resolver
	a.resolver = nil
	a.mu.Unlock()
	if r != nil {
		a.dropped(r)
		r.Close()
	}
}

func (a *agent) dropped(r *resolver.Resolver) {
	if n := r.Dropped(); n > 0 {
		a.monitor.Gap("Some DNS lookups got no answer, because the resolver was overloaded.")
		fmt.Fprintf(a.log, "resolver: %d lookups dropped\n", n)
	}
}

// checkResolver turns the resolver off if it stops working, because programs
// would otherwise get no answers.
func (a *agent) checkResolver(ctx context.Context) {
	a.mu.Lock()
	r := a.resolver
	a.mu.Unlock()
	if r == nil {
		return
	}
	tick := time.NewTicker(healthInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		checkCtx, cancel := context.WithTimeout(ctx, healthTimeout)
		err := r.Check(checkCtx)
		cancel()
		if err != nil && ctx.Err() == nil {
			a.stopResolver()
			a.problem(fmt.Sprintf("DNS lookups were no longer recorded from %s.", time.Now().UTC().Format("15:04:05 UTC")))
			fmt.Fprintln(a.log, "resolver:", err)
			return
		}
	}
}

// watchDocker follows Docker if it is there. It returns once the containers
// that exist already are known.
func (a *agent) watchDocker(ctx context.Context) {
	if _, err := os.Stat(dockerSocket); errors.Is(err, os.ErrNotExist) {
		return
	}
	ready, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		if err := newDocker(dockerSocket, a.monitor).watch(ctx, ready); err != nil {
			a.problem("Reading containers from Docker failed, so some may be shown without a name or with the wrong step.")
			fmt.Fprintln(a.log, "docker:", err)
		}
	}()
	select {
	case <-ready:
	case <-done:
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		a.problem("Docker didn't answer in time, so some containers may be shown without a name.")
	}
}

// problem records something that makes the report incomplete.
func (a *agent) problem(s string) {
	a.monitor.Gap(s)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.problems = append(a.problems, s)
}

// sendCanary makes a harmless event and waits for it. Events arrive in order,
// so everything before it has then been recorded too.
func (a *agent) sendCanary(ctx context.Context) error {
	select {
	case a.canaryBusy <- struct{}{}:
		defer func() { <-a.canaryBusy }()
	case <-ctx.Done():
		return errLate
	}
	select {
	case <-a.canary:
	default:
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, tetragon.CanaryProtocol)
	if err != nil {
		return err
	}
	syscall.Close(fd)
	select {
	case <-a.canary:
		return nil
	case <-a.tetragon.Exited():
		return errors.New("Tetragon stopped")
	case <-ctx.Done():
		return errLate
	}
}

var errLate = errors.New("the test event didn't arrive")

// check looks for anything that would make the report incomplete.
func (a *agent) check(ctx context.Context) error {
	if err := a.sendCanary(ctx); err != nil {
		return err
	}
	return a.tetragon.CheckPolicies(ctx)
}

func (a *agent) checkHealth(ctx context.Context) {
	tick := time.NewTicker(healthInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		checkCtx, cancel := context.WithTimeout(ctx, healthTimeout)
		err := a.check(checkCtx)
		cancel()
		if err != nil && ctx.Err() == nil {
			a.stopped.Store(true)
			a.problem(fmt.Sprintf("Monitoring stopped working at %s.", time.Now().UTC().Format("15:04:05 UTC")))
			fmt.Fprintln(a.log, "health:", err)
			return // one report is enough; nothing here repairs itself
		}
	}
}

func (a *agent) health() Health {
	a.mu.Lock()
	defer a.mu.Unlock()
	return Health{
		Healthy:  len(a.problems) == 0,
		Started:  a.started,
		Tetragon: tetragon.Version,
		Problems: append([]string{}, a.problems...),
		Policy:   a.policy,
	}
}

// report waits for events in flight, then returns everything recorded.
func (a *agent) report(ctx context.Context) *monitor.Report {
	if !a.stopped.Load() {
		checkCtx, cancel := context.WithTimeout(ctx, reportTimeout)
		err := a.check(checkCtx)
		cancel()
		if err != nil {
			a.problem("Monitoring stopped working before the end of the job.")
			fmt.Fprintln(a.log, "report:", err)
		}
	}
	if lost, err := a.tetragon.Lost(ctx); err != nil {
		a.monitor.Gap("Lost events could not be counted.")
		fmt.Fprintln(a.log, "lost events:", err)
	} else if lost > 0 {
		a.monitor.Gap(fmt.Sprintf("Tetragon lost %d events.", lost))
	}
	a.mu.Lock()
	r := a.resolver
	a.mu.Unlock()
	if r != nil {
		a.dropped(r)
	}
	return a.monitor.Report(time.Now())
}

func (a *agent) serve(ctx context.Context) error {
	os.Remove(Socket) // left behind if the agent was killed
	l, err := net.Listen("unix", Socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(Socket, 0o666); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, a.health())
	})
	mux.HandleFunc("GET /report", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, a.report(r.Context()))
	})
	mux.HandleFunc("GET /summary", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		io.WriteString(w, a.report(r.Context()).Markdown())
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 8 << 10}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
