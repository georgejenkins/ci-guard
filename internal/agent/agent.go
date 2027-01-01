// Package agent watches a job on a GitHub-hosted runner, and applies its policy.
// It runs as root, outside the job's own processes.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/georgejenkins/ci-guard/internal/builder"
	"github.com/georgejenkins/ci-guard/internal/gateway"
	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/runnerlog"
	"github.com/georgejenkins/ci-guard/internal/tetragon"
)

const (
	// Dir holds the installed programs, and RunDir the sockets. Only root can
	// write to either.
	Dir    = "/usr/lib/ci-guard"
	RunDir = "/run/ci-guard"
	// Socket serves health and the report. Any process may read it; nothing
	// can change the agent through it.
	Socket = RunDir + "/agent.sock"

	healthInterval = 10 * time.Second
	// A busy VM can delay events by several seconds.
	healthTimeout = 30 * time.Second
	reportTimeout = 15 * time.Second
	// startTimeout is how long the agent may take to start. That is seconds on
	// a hosted runner, but can be minutes on a VM that is emulated.
	startTimeout = 6 * time.Minute
)

// State says how far the agent is.
type State string

const (
	StateStarting State = "starting"
	StateReady    State = "ready"
	StateFailed   State = "failed"
)

// Health is the agent's own state.
type Health struct {
	State State `json:"state"`
	// Error says why the agent failed.
	Error string `json:"error,omitempty"`
	// Enforced means that a failure or a problem must fail the job.
	Enforced bool      `json:"enforced"`
	Started  time.Time `json:"started"`
	Tetragon string    `json:"tetragon"`
	Problems []string  `json:"problems"`
	// Policy is null if the job has none.
	Policy *monitor.ReportPolicy `json:"policy"`
	// Env has variables that later steps need, and Path more folders with
	// programs.
	Env  map[string]string `json:"env,omitempty"`
	Path []string          `json:"path,omitempty"`
	// Stopped is the alert that made the agent stop the job, or empty.
	Stopped string `json:"stopped,omitempty"`
}

type agent struct {
	log        io.Writer
	runner     *runner
	hasDocker  bool
	monitor    *monitor.Monitor
	handler    *tetragon.Handler
	tetragon   *tetragon.Tetragon
	canary     chan struct{}
	canaryBusy chan struct{} // holds one value while a test event is awaited
	stopped    atomic.Bool   // events no longer arrive
	events     *events       // nil if there is no gateway
	guard      []int         // ci-guard's own processes
	// policy is nil if the job has none, and binder if no server gave it.
	policy  *policy.Effective
	binder  *binder
	killOn  []string  // the alerts that stop the job
	uploads *uploader // nil if there is no policy server
	sources *sources  // nil if source files aren't watched
	// settings is nil if what steps leave for later ones isn't checked.
	settings *settings

	mu     sync.Mutex
	health Health
}

// Run watches the job until ctx ends. If something fails in a job whose policy
// must be enforced, it stays to say so, with the network closed.
func Run(ctx context.Context, log io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := os.MkdirAll(RunDir, 0o755); err != nil {
		return err
	}
	setup, err := takeSetup(setupFile)
	if err != nil {
		return err
	}
	a := &agent{log: log, canary: make(chan struct{}, 1), canaryBusy: make(chan struct{}, 1)}
	// Until the policy is known, assume the worst.
	a.health = Health{State: StateStarting, Enforced: true, Tetragon: tetragon.Version, Problems: []string{}}
	served := make(chan error, 1)
	go func() { served <- a.serve(ctx) }()

	err = a.start(ctx, setup)
	defer func() {
		if a.tetragon != nil {
			a.tetragon.Stop()
		}
	}()
	if ctx.Err() != nil {
		return nil
	}
	a.mu.Lock()
	a.health.State = StateReady
	if err != nil {
		a.health.State, a.health.Error = StateFailed, err.Error()
		fmt.Fprintln(log, "failed:", err)
	}
	a.mu.Unlock()
	return <-served
}

// start sets everything up. The parts that take long run at the same time.
func (a *agent) start(ctx context.Context, setup *Setup) error {
	startCtx, stop := context.WithTimeout(ctx, startTimeout)
	defer stop()
	begin := time.Now()
	after := func(part string) { fmt.Fprintf(a.log, "%s after %.1f s\n", part, time.Since(begin).Seconds()) }
	var err error
	if a.hasDocker, err = linkDocker(); err != nil {
		err = fmt.Errorf("finding Docker: %w", err)
	}
	var runnerErr error
	if a.runner, runnerErr = findRunner("/proc"); runnerErr != nil {
		err = errors.Join(err, runnerErr)
	}
	network := make(chan error, 1)
	var config *gateway.Config
	go func() {
		c, err := a.startNetwork(ctx, startCtx, setup)
		config = c
		if a.isEnforced() && c != nil {
			// This is needed after a failure too, because some steps always run.
			after("the network is ready")
			err = errors.Join(err, a.lock(ctx, startCtx, c, setup.Installer))
		}
		after("the network and the VM are ready")
		network <- err
	}()
	if err == nil {
		// Its policies must go on blocking if a step manages to stop it.
		err = a.startMonitor(ctx, startCtx, setup)
		after("monitoring began")
	}
	if err = errors.Join(err, <-network); err != nil {
		return err
	}
	if h := a.getHealth(); h.Policy != nil {
		a.monitor.SetPolicy(*h.Policy, a.policy)
	}
	if err := a.startSettings(setup); err != nil {
		a.problem("Settings that steps leave for later ones are not checked.")
		fmt.Fprintln(a.log, err)
	}
	if err := a.protect(startCtx, config, setup.Workspace); err != nil {
		return err
	}
	if a.policy != nil && slices.Contains(a.policy.Tetragon, policy.SourcePolicy) {
		if err := a.watchSources(ctx, startCtx, setup.Workspace); err != nil {
			return fmt.Errorf("watching source files: %w", err)
		}
	}
	// Docker may have been restarted, so nothing could follow it before.
	a.watchDocker(ctx)
	if err := a.sendCanary(startCtx); err != nil {
		return fmt.Errorf("no events arrive from Tetragon: %w", err)
	}
	if a.events != nil {
		a.events.handle = record(a.monitor)
		close(a.events.ready)
	}
	if a.isEnforced() {
		a.killOn = a.policy.KillOn
	}
	a.monitor.OnAlert(a.raised)
	if a.settings != nil {
		go a.settings.run(ctx)
	}
	go a.afterInstall(ctx, setup.Installer, a.isEnforced() && !a.policy.Sudo)
	if a.binder != nil {
		a.uploads = newUploader(a.monitor, a.binder.events, a.isNew)
		go a.upload(ctx)
	}
	go a.checkHealth(ctx)
	after("the setup is done")
	return nil
}

// watchSources begins to look for changes to source files.
func (a *agent) watchSources(ctx, startCtx context.Context, workspace string) error {
	if !filepath.IsAbs(workspace) {
		return errors.New("the action didn't say where the job's workspace is")
	}
	s, err := newSources(a.monitor, a.tetragon, a.runner.pids, workspace, a.log)
	if err != nil {
		return err
	}
	a.handler.Follow(&tetragon.Sources{CheckedOut: s.checkedOut, Changed: s.changed})
	if err := a.tetragon.WatchCheckouts(startCtx, s.inner); err != nil {
		return err
	}
	a.sources = s
	go s.watch(ctx)
	return nil
}

// startSettings begins to follow what steps leave for later ones.
func (a *agent) startSettings(setup *Setup) error {
	if !filepath.IsAbs(setup.Workspace) {
		return errors.New("the action didn't say where the job's workspace is")
	}
	u, err := user.LookupId(strconv.Itoa(int(a.runner.uid)))
	if err != nil {
		return err
	}
	a.settings, err = newSettings(a.monitor, policy.RiskySettingsOf(a.policy), a.runner.pids, setup.Workspace, u.HomeDir, containerOf(setup.Installer) != "", a.problem)
	return err
}

// finishSettings raises the last alerts about them. Tetragon's events have to
// be there already.
func (a *agent) finishSettings(ctx context.Context) {
	if a.settings == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.settings.finish()
	}()
	select {
	case <-done:
	case <-ctx.Done(): // a step could have made a file system that hangs
		a.monitor.Gap("Some settings that steps left for later ones were not checked.")
	}
}

// startMonitor begins to record what the job's processes do.
func (a *agent) startMonitor(ctx, startCtx context.Context, setup *Setup) error {
	workerLog, err := os.Open(a.runner.log)
	if err != nil {
		return err
	}
	steps := runnerlog.New()
	if a.tetragon, err = tetragon.Start(startCtx, filepath.Join(Dir, "tetragon"), RunDir, a.log); err != nil {
		return err
	}
	stream, err := a.tetragon.Subscribe(ctx)
	if err != nil {
		return err
	}
	if err := a.tetragon.Record(startCtx); err != nil {
		return err
	}
	started := time.Now()
	a.mu.Lock()
	a.monitor = monitor.New(steps, started, a.runner.pids)
	a.monitor.Installing(setup.Installer)
	a.health.Started = started
	a.mu.Unlock()

	a.handler = &tetragon.Handler{
		Monitor:  a.monitor,
		Self:     []int{os.Getpid(), a.tetragon.PID()},
		Program:  filepath.Join(Dir, agentUnit),
		User:     a.runner.uid,
		Resolver: builder.Resolver,
		Runner:   a.runner.pids,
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
					a.stop("Tetragon's event stream ended, so later activity is missing.", err)
				}
				return
			}
			a.handler.Handle(ev)
		}
	}()
	go func() {
		defer workerLog.Close()
		if err := runnerlog.Tail(ctx, workerLog, steps); err != nil {
			a.problem("Reading the runner's log failed, so later steps are missing.")
			fmt.Fprintln(a.log, "runner log:", err)
		}
	}()
	return nil
}

// startNetwork gets the job's policy and starts the gateway with it. If there
// should be a policy but isn't, the network closes.
func (a *agent) startNetwork(ctx, startCtx context.Context, setup *Setup) (*gateway.Config, error) {
	b := newBinder(setup)
	j, policyErr := b.policy(startCtx)
	if b.key != nil {
		a.binder = b
		go a.reportHealth(ctx, b)
	}
	if policyErr != nil {
		policyErr = fmt.Errorf("this job has no policy: %w", policyErr)
		strict := policy.StrictDefault().WithRepository("")
		j = &jobPolicy{policy: &strict}
	}
	c := &gateway.Config{Policy: j.policy}
	java := new(javaTrust)
	enforce := j.policy != nil && j.policy.Mode == policy.ModeEnforce
	if enforce {
		if a.hasDocker && c.Policy.Docker != policy.DockerNone {
			c.Interface, c.Containers = builder.Interface, allowsContainers(c.Policy)
			p := *c.Policy
			p.HTTPS = append(slices.Clone(p.HTTPS), builder.Download())
			c.Policy = &p
		}
		var err error
		if c.Authority, err = gateway.NewAuthority(c); err != nil {
			return nil, errors.Join(policyErr, err)
		}
	} else if j.policy != nil && j.policy.TLSVisibility != policy.VisibilityOff {
		var err error
		if java, err = a.readRequests(startCtx, c, setup.Installer); err != nil {
			c.Authority, java = nil, new(javaTrust)
			a.problem("Encrypted requests are not read, although the policy says so. The report has only their hosts.")
			fmt.Fprintln(a.log, "reading encrypted requests:", err)
		}
	}
	a.mu.Lock()
	a.health.Enforced = enforce
	if policyErr == nil && j.policy != nil {
		a.health.Policy = &j.report
	}
	a.policy = j.policy
	a.mu.Unlock()
	if j.problem != "" {
		a.problem(j.problem)
	}

	err := startGateway(startCtx, c, enforce)
	switch {
	case err == nil:
		a.events = &events{ready: make(chan struct{}), trusts: java.trusts}
		go a.followGateway(ctx)
		go a.sayAlive(ctx)
	case enforce:
		return c, errors.Join(policyErr, err)
	default:
		// The rest of the report is still useful.
		a.problem("DNS lookups are not recorded and the central blocklist doesn't apply, because the gateway didn't start.")
		fmt.Fprintln(a.log, err)
	}
	return c, policyErr
}

func (a *agent) isEnforced() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.health.Enforced
}

// watchDocker follows Docker if it is there. It returns once the containers
// that exist already are known.
func (a *agent) watchDocker(ctx context.Context) {
	if !a.hasDocker {
		return
	}
	ready, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		if err := newDocker(daemonSocket, a.monitor).watch(ctx, ready); err != nil {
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

// problem records something that makes the report incomplete, or the rules
// unreliable.
func (a *agent) problem(s string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.health.Problems = append(a.health.Problems, s)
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
			a.stop(fmt.Sprintf("Monitoring stopped working at %s.", now()), err)
			return // one report is enough; nothing here repairs itself
		}
		if a.events == nil {
			continue
		}
		syncCtx, cancel := context.WithTimeout(ctx, healthTimeout)
		err = a.events.sync(syncCtx)
		cancel()
		if err != nil && !errors.Is(err, errNoGateway) && ctx.Err() == nil {
			a.tampered(fmt.Sprintf("The gateway stopped answering at %s.", now()), "the gateway stopped answering", err)
			return
		}
		if err := a.checkFirewall(ctx); err != nil && ctx.Err() == nil {
			a.tampered(fmt.Sprintf("The firewall no longer refused traffic at %s.", now()), "the firewall's rules stopped working", err)
			return
		}
	}
}

func now() string { return time.Now().UTC().Format("15:04:05 UTC") }

// stop records that the agent no longer sees what steps do.
func (a *agent) stop(problem string, err error) {
	if a.stopped.Swap(true) {
		return
	}
	a.tampered(problem, "monitoring stopped", err)
}

// tampered records a problem that a step may have caused.
func (a *agent) tampered(problem, detail string, err error) {
	a.problem(problem)
	a.monitor.Tampering(time.Now(), detail)
	fmt.Fprintf(a.log, "%s: %v\n", detail, err)
}

func (a *agent) getHealth() Health {
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.health
	h.Problems = append([]string{}, h.Problems...)
	return h
}

// report waits for events in flight, then returns everything recorded.
func (a *agent) report(ctx context.Context) *monitor.Report {
	ctx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()
	if !a.stopped.Load() {
		if err := a.check(ctx); err != nil {
			a.problem("Monitoring stopped working before the end of the job.")
			fmt.Fprintln(a.log, "report:", err)
		}
		if lost, err := a.tetragon.Lost(ctx); err != nil {
			a.monitor.Gap("Lost events could not be counted.")
			fmt.Fprintln(a.log, "lost events:", err)
		} else if lost > 0 {
			a.monitor.Gap(fmt.Sprintf("Tetragon lost %d events.", lost))
		}
	}
	if a.events != nil {
		if err := a.events.sync(ctx); err != nil {
			a.monitor.Gap("The gateway's last events are missing.")
			fmt.Fprintln(a.log, "report:", err)
		}
	}
	if a.sources != nil {
		a.sources.compare(true)
	}
	a.finishSettings(ctx)
	for _, p := range a.getHealth().Problems {
		a.monitor.Gap(p)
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
		writeJSON(w, a.getHealth())
	})
	whenReady := func(show func(w http.ResponseWriter, r *monitor.Report)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if a.getHealth().State != StateReady {
				http.Error(w, "the agent isn't running", http.StatusServiceUnavailable)
				return
			}
			show(w, a.report(r.Context()))
		}
	}
	mux.HandleFunc("GET /flush", func(w http.ResponseWriter, r *http.Request) {
		if a.getHealth().State == StateReady {
			a.flush(r.Context())
		}
	})
	mux.HandleFunc("GET /report", whenReady(func(w http.ResponseWriter, r *monitor.Report) { writeJSON(w, r) }))
	mux.HandleFunc("GET /summary", whenReady(func(w http.ResponseWriter, r *monitor.Report) {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		io.WriteString(w, r.Markdown())
	}))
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
