// Package monitor collects what a job's processes do and works out which
// workflow step each action belongs to.
package monitor

import (
	"maps"
	"net/netip"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/redact"
	"github.com/georgejenkins/ci-guard/internal/runnerlog"
)

// Process is one process, with its arguments already redacted.
type Process struct {
	ExecID string
	PID    int
	Binary string
	Args   string
	Start  time.Time
	// Container is the start of a Docker container ID, or empty.
	Container string
}

// Chain is a process followed by its parent, grandparent and so on.
type Chain []Process

// Connection is one or more outbound connections from a process to the same
// place.
type Connection struct {
	First    time.Time
	Count    int
	Protocol string
	Dest     netip.AddrPort // the port is 0 if the protocol has none
	Denied   bool           // Tetragon stopped it
	Chain    Chain
}

// Alert is something a build step rarely needs to do.
type Alert struct {
	Time    time.Time
	Count   int
	Name    string
	Detail  string
	Blocked bool
	Chain   Chain // empty if it isn't known who did it
}

// Container is a Docker container.
type Container struct {
	ID      string
	Name    string
	Image   string
	Created time.Time
	Started time.Time
	Addrs   []netip.Addr
}

// dockerClient is a process that connected to the Docker daemon.
type dockerClient struct {
	chain    Chain
	from, to time.Time // to is zero while it runs
}

const (
	maxConnections = 50000
	maxAlerts      = 5000
	// At least reservedAlerts of each kind are kept, also beyond maxAlerts, so that
	// a step can't hide one behind a flood of others. The rest is only counted.
	reservedAlerts = 100
	maxClients     = 20000
	maxContainers  = 5000
	maxLineages    = 500000
)

// lineage is the step process that a process descends from, and the runner. It
// is kept because a process whose parent exits is given a new one.
type lineage struct {
	tail     Chain
	from, to time.Time // to is zero while the process runs
}

// clockSlack allows for small differences between Tetragon's timestamps.
const clockSlack = time.Second

func (l lineage) covers(start time.Time) bool {
	return !start.Before(l.from.Add(-clockSlack)) && (l.to.IsZero() || !start.After(l.to.Add(clockSlack)))
}

type connectionKey struct {
	execID   string
	protocol string
	dest     netip.AddrPort
}

type alertKey struct {
	execID, name, detail string
	blocked              bool
}

// alertKind is what has places of its own among the alerts. Those that the policy
// expects can't take the places of others with the same name.
type alertKind struct {
	name     string
	expected bool
}

// Monitor holds a job's activity. It is safe for concurrent use.
type Monitor struct {
	log    *runnerlog.Log
	start  time.Time
	runner []int

	mu          sync.Mutex
	connections map[connectionKey]*Connection
	alerts      map[alertKey]*Alert
	kinds       map[alertKind]int // how many alerts of each are kept
	unkept      map[alertKind]int // and how often others that matter were raised
	containers  map[string]*Container
	clients     map[string]*dockerClient // by exec ID
	lineages    map[int]lineage          // by process ID
	tails       map[string]Chain         // shared by lineages, by exec ID
	programs    map[programKey]*Program
	names       *nameCache    // by programName
	paths       *nameCache    // by redact.Path
	unrecorded  int           // programs that didn't fit
	entered     map[int]entry // by process ID
	loaders     map[int]loading
	installer   int       // process ID, or 0
	installed   time.Time // when that had ended, or zero
	rootSince   time.Time // when WatchRoot began, or zero
	flows       flows
	dns         lookups
	web         requests
	refused     map[refusedKey]*refused
	policy      *ReportPolicy
	effective   *policy.Effective
	baseline    *Baseline
	onAlert     func(ReportAlert)
	dropped     int
	gaps        []string
}

// New returns a Monitor whose coverage begins at start. runner holds the
// process IDs of the GitHub runner.
func New(log *runnerlog.Log, start time.Time, runner []int) *Monitor {
	return &Monitor{
		log:         log,
		start:       start,
		runner:      runner,
		connections: make(map[connectionKey]*Connection),
		alerts:      make(map[alertKey]*Alert),
		kinds:       make(map[alertKind]int),
		unkept:      make(map[alertKind]int),
		containers:  make(map[string]*Container),
		clients:     make(map[string]*dockerClient),
		lineages:    make(map[int]lineage),
		tails:       make(map[string]Chain),
		programs:    make(map[programKey]*Program),
		entered:     make(map[int]entry),
		loaders:     make(map[int]loading),
		names:       newNames(programName),
		paths:       newNames(redact.Path),
		flows:       newFlows(),
		dns:         newLookups(),
		web:         newRequests(),
		refused:     make(map[refusedKey]*refused),
	}
}

// Connect records an outbound connection, or a packet if the protocol has no
// connections. flow's ports are 0 if the protocol has none.
func (m *Monitor) Connect(t time.Time, chain Chain, flow Flow) {
	if len(chain) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if flow.Protocol == "tcp" && proxied(flow.Server.Port()) {
		m.flows.send(flow, send{t, m.repair(chain)})
	}
	key := connectionKey{chain[0].ExecID, flow.Protocol, flow.Server}
	if c := m.connections[key]; c != nil {
		c.Count++
		return
	}
	if len(m.connections) >= maxConnections {
		m.dropped++
		return
	}
	m.connections[key] = &Connection{First: t, Count: 1, Protocol: flow.Protocol, Dest: flow.Server, Chain: m.repair(chain)}
}

// Deny records a connection that Tetragon stopped before the kernel did
// anything for it.
func (m *Monitor) Deny(t time.Time, chain Chain, protocol string, server netip.AddrPort) {
	if len(chain) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := connectionKey{chain[0].ExecID, protocol, server}
	if c := m.connections[key]; c != nil {
		c.Count++
		c.Denied = true
	} else if len(m.connections) < maxConnections {
		m.connections[key] = &Connection{First: t, Count: 1, Protocol: protocol, Dest: server, Chain: m.repair(chain), Denied: true}
	} else {
		m.dropped++
	}
}

// Tampering records that something stopped or changed ci-guard, if it isn't
// known what did.
func (m *Monitor) Tampering(t time.Time, detail string) {
	m.alert(t, nil, policy.AlertTampering, detail, false)
}

// SourceChanged records that a source file changed, if it isn't known what did
// that.
func (m *Monitor) SourceChanged(t time.Time, detail string) {
	m.alert(t, nil, policy.AlertSourceChanged, detail, false)
}

// RiskySetting records that a step left something for later ones, if it isn't
// known which of its programs did that.
func (m *Monitor) RiskySetting(t time.Time, detail string) {
	m.alert(t, nil, policy.AlertRiskySetting, detail, false)
}

// Alert records an alert. blocked means that the attempt failed.
func (m *Monitor) Alert(t time.Time, chain Chain, name, detail string, blocked bool) {
	if len(chain) > 0 {
		m.alert(t, chain, name, detail, blocked)
	}
}

func (m *Monitor) alert(t time.Time, chain Chain, name, detail string, blocked bool) {
	m.mu.Lock()
	a := m.addAlert(t, chain, name, detail, blocked)
	f := m.onAlert
	if a == nil || f == nil {
		m.mu.Unlock()
		return
	}
	o := m.alertOrigin(a)
	matters := relevant(a, o)
	r := m.reportAlert(a, o)
	m.mu.Unlock()
	if matters {
		f(r)
	}
}

// addAlert returns the alert if it is new. One that there is no place for is
// returned too, because it may have to stop the job. m.mu must be held.
func (m *Monitor) addAlert(t time.Time, chain Chain, name, detail string, blocked bool) *Alert {
	key := alertKey{name: name, detail: detail, blocked: blocked}
	if len(chain) > 0 {
		key.execID = chain[0].ExecID
	}
	if len(chain) > 0 {
		// A shell starts a new process for each command, and a loop can start
		// thousands.
		switch name {
		case policy.AlertRootGained:
			key.execID = m.anchor(chain)
		case policy.AlertHiddenProgram, policy.AlertProgramNotAllowed, policy.AlertKernelFeature, policy.AlertProcessEnvironment, policy.AlertRiskySetting:
			key.execID = m.anchor(chain) + " " + chain[0].Binary
		}
	}
	if a := m.alerts[key]; a != nil {
		a.Count++
		return nil
	}
	a := &Alert{Time: t, Count: 1, Name: name, Detail: detail, Blocked: blocked, Chain: m.repair(chain)}
	kind := alertKind{name, m.expected(a) != ""}
	if len(m.alerts) >= maxAlerts && m.kinds[kind] >= reservedAlerts {
		if relevant(a, m.alertOrigin(a)) {
			m.unkept[kind]++
		}
		return a
	}
	m.kinds[kind]++
	m.alerts[key] = a
	return a
}

// DockerClient records that a process connected to the Docker daemon.
func (m *Monitor) DockerClient(t time.Time, chain Chain) {
	if len(chain) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clients[chain[0].ExecID] == nil && len(m.clients) < maxClients {
		m.clients[chain[0].ExecID] = &dockerClient{chain: m.repair(chain), from: t}
	}
}

// follow remembers which step a process belongs to before it runs a program, and
// returns the chain that leads to the step. m.mu must be held.
func (m *Monitor) follow(t time.Time, chain Chain) Chain {
	pid := chain[0].PID
	chain = m.repair(chain)
	i := slices.IndexFunc(chain, m.isRunner)
	if i < 1 {
		delete(m.lineages, pid)
		return chain
	}
	if len(m.lineages) >= maxLineages {
		maps.DeleteFunc(m.lineages, func(_ int, l lineage) bool { return !l.to.IsZero() })
	}
	tail := m.tails[chain[i-1].ExecID]
	if tail == nil {
		tail = slices.Clone(chain[i-1 : i+1])
		m.tails[chain[i-1].ExecID] = tail
	}
	m.lineages[pid] = lineage{tail: tail, from: t}
	return chain
}

// repair restores the end of a chain that no longer leads to the runner
// because one of its processes was given a new parent. m.mu must be held.
func (m *Monitor) repair(chain Chain) Chain {
	if slices.ContainsFunc(chain, m.isRunner) {
		return chain
	}
	for i, p := range chain {
		if l, ok := m.lineages[p.PID]; ok && l.covers(p.Start) {
			return slices.Concat(chain[:i+1], l.tail)
		}
	}
	return chain
}

// Exit records that a process ended.
func (m *Monitor) Exit(t time.Time, pid int, execID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.lineages[pid]; ok && l.to.IsZero() {
		l.to = t
		m.lineages[pid] = l
	}
	if c := m.clients[execID]; c != nil && c.to.IsZero() {
		c.to = t
	}
}

// Running lists the processes that descend from the runner and haven't ended,
// even if they were given a new parent.
func (m *Monitor) Running() []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []int
	for pid, l := range m.lineages {
		if l.to.IsZero() {
			out = append(out, pid)
		}
	}
	return out
}

// AddContainer records or updates a container. Zero fields leave what is
// already known unchanged.
func (m *Monitor) AddContainer(c Container) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.containers[c.ID]
	if old == nil {
		if len(m.containers) < maxContainers {
			m.containers[c.ID] = &c
		}
		return
	}
	if c.Name != "" {
		old.Name = c.Name
	}
	if c.Image != "" {
		old.Image = c.Image
	}
	if !c.Created.IsZero() {
		old.Created = c.Created
	}
	for _, a := range c.Addrs {
		if !slices.Contains(old.Addrs, a) {
			old.Addrs = append(old.Addrs, a)
		}
	}
	// Keep the first start: a restart begins no new step.
	if old.Started.IsZero() {
		old.Started = c.Started
	}
}

// SetPolicy records the job's policy.
func (m *Monitor) SetPolicy(p ReportPolicy, e *policy.Effective) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policy, m.effective = &p, e
}

// SetBaseline records how the job compares with earlier runs of its workflow.
func (m *Monitor) SetBaseline(b *Baseline) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.baseline = b
}

// OnAlert calls f with every later alert that matters, when it is first raised.
// One that there is no place for can come again.
func (m *Monitor) OnAlert(f func(ReportAlert)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onAlert = f
}

// Gap records a reason why the report may be incomplete.
func (m *Monitor) Gap(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.Contains(m.gaps, reason) {
		m.gaps = append(m.gaps, reason)
	}
}

// Source says what kind of process did something.
type Source string

const (
	SourceStep      Source = "step"      // a step's own process
	SourceContainer Source = "container" // a process in a Docker container
	SourceDocker    Source = "docker"    // the Docker daemon: image pulls and builds
	SourceRunner    Source = "runner"    // the GitHub runner itself
	SourceSystem    Source = "system"    // anything else on the VM
)

// Method says how a step was worked out, from most to least certain.
type Method string

const (
	MethodProcess Method = "process" // it descends from the step's process
	MethodClient  Method = "client"  // the step was talking to Docker at the time
	MethodTime    Method = "time"    // the step was running at the time
)

// Origin is where an action came from.
type Origin struct {
	Source Source
	// Steps has several entries if any one of them could be responsible.
	Steps     []int
	Method    Method
	Container *Container
}

// containerStartSlack allows for the time between Docker reporting that a
// container started and its first process running.
const containerStartSlack = 2 * time.Second

// origin works out where an action at time t came from. m.mu must be held.
func (m *Monitor) origin(t time.Time, chain Chain) Origin {
	o := Origin{Source: SourceSystem}

	// The last process in the chain that runs in a container is the first one
	// that was started in it.
	inside := -1
	for i, p := range chain {
		if p.Container != "" {
			inside = i
		}
	}
	if inside >= 0 {
		o.Source = SourceContainer
		o.Container = m.container(chain[inside].Container)
	}

	if steps, method, ok := m.stepOf(chain); ok {
		if o.Source == SourceSystem {
			o.Source = SourceStep
		}
		o.Steps, o.Method = steps, method
		return o
	}

	if inside >= 0 {
		// A container's own command belongs to whoever created the container.
		// Anything else in it was started later, by docker exec.
		at := chain[inside].Start
		if c := o.Container; c != nil && !c.Created.IsZero() && !at.After(c.Started.Add(containerStartSlack)) {
			at = c.Created
		}
		o.Steps, o.Method = m.dockerSteps(at)
		return o
	}

	if i := slices.IndexFunc(chain, isDaemon); i >= 0 {
		o.Source = SourceDocker
		// A build step runs under the daemon but outside any container. Use
		// the time it started, because it may outlast the action itself.
		for i > 0 && isDaemon(chain[i-1]) {
			i--
		}
		if i > 0 {
			t = chain[i-1].Start
		}
		o.Steps, o.Method = m.dockerSteps(t)
		return o
	}

	if m.isRunner(chain[0]) {
		o.Source = SourceRunner
	}
	return o
}

// stepOf finds the step that a process descends from.
func (m *Monitor) stepOf(chain Chain) ([]int, Method, bool) {
	for i, p := range chain {
		if logged, ok := m.log.Process(p.PID, p.Start); ok && len(logged.Steps) > 0 {
			return logged.Steps, MethodProcess, true
		}
		if i+1 < len(chain) && m.isRunner(chain[i+1]) && !m.isRunner(p) {
			// Started by the runner, but missing from its log.
			steps := m.log.At(p.Start)
			return steps, MethodTime, len(steps) > 0
		}
	}
	return nil, "", false
}

// dockerSteps finds the steps that were using Docker at a time.
func (m *Monitor) dockerSteps(t time.Time) ([]int, Method) {
	var steps []int
	for _, c := range m.clients {
		if c.from.After(t) || (!c.to.IsZero() && c.to.Before(t)) {
			continue
		}
		s, _, _ := m.stepOf(c.chain)
		steps = append(steps, s...)
	}
	if len(steps) > 0 {
		slices.Sort(steps)
		return slices.Compact(steps), MethodClient
	}
	return m.log.At(t), MethodTime
}

func (m *Monitor) container(prefix string) *Container {
	for id, c := range m.containers {
		if strings.HasPrefix(id, prefix) {
			return c
		}
	}
	return nil
}

func isDaemon(p Process) bool {
	switch b := path.Base(p.Binary); b {
	case "dockerd", "containerd", "runc", "buildkitd", "buildkit-runc", "docker-proxy", "docker-init":
		return true
	default:
		return strings.HasPrefix(b, "containerd-shim")
	}
}

// isRunner goes by process ID, because a step can give its programs any name.
func (m *Monitor) isRunner(p Process) bool { return slices.Contains(m.runner, p.PID) }
