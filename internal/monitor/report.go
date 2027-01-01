package monitor

import (
	"cmp"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

// Report is what the agent observed, ready to show or store.
type Report struct {
	Version  int         `json:"version"`
	Mode     policy.Mode `json:"mode"`
	Started  time.Time   `json:"started"`
	Finished time.Time   `json:"finished"`
	// Gaps say what the report may be missing. Empty means that nothing is
	// known to be missing since Started.
	Gaps  []string     `json:"gaps"`
	Steps []ReportStep `json:"steps"`
	// Policy is null if the job has none.
	Policy      *ReportPolicy      `json:"policy"`
	Lookups     []ReportLookup     `json:"lookups"`
	Requests    []ReportRequest    `json:"requests"`
	Connections []ReportConnection `json:"connections"`
	Programs    []ReportProgram    `json:"programs"`
	Alerts      []ReportAlert      `json:"alerts"`
	// ExpectedAlerts are those that the policy says are normal for the job.
	ExpectedAlerts []ReportAlert `json:"expected_alerts"`
	// Baseline is null if no policy server knows the job's workflow.
	Baseline *Baseline `json:"baseline"`

	effective *policy.Effective // null if the job has no policy
}

// ReportPolicy is the policy that the job was given.
type ReportPolicy struct {
	// Name is the central policy's file, or the repository's own where there is
	// no policy server. It is empty for the strict default.
	Name    string      `json:"name"`
	Version string      `json:"version,omitempty"`
	Mode    policy.Mode `json:"mode"`
	// Reason says why the strict default applies, or why the mode isn't what
	// the policy says.
	Reason string `json:"reason,omitempty"`
	// Local is the commit of the repository's own policy, if it has one.
	Local string `json:"local,omitempty"`
	// Entry is the entry under jobs in the repository's own policy that covers
	// the job, such as ci.yml/build, if it has one.
	Entry string `json:"entry,omitempty"`
	// NotApplied lists what the repository's own policy asks for in vain.
	NotApplied []string `json:"not_applied,omitempty"`
	// Advisory says why a step can switch the rules off, if it can.
	Advisory string `json:"advisory,omitempty"`
}

// ReportLookup is one or more DNS lookups of a name by the same program in the
// same step.
type ReportLookup struct {
	ReportOrigin
	Name   string   `json:"name"`
	Types  []string `json:"types"`
	Result string   `json:"result"`
	Found  bool     `json:"found"` // it has an address
	// Inside is true if the program was told that the name is the VM itself.
	// Connections to it are left out.
	Inside bool      `json:"inside"`
	Count  int       `json:"count"`
	First  time.Time `json:"first"`
	// Allowed is null if the job has no policy, or if the name was looked up
	// by the GitHub runner or the VM itself.
	Allowed *bool `json:"allowed"`
	// Blocked is true if the program was told that the name doesn't exist.
	Blocked bool `json:"blocked"`
}

// ReportRequest is one or more requests by the same program in the same step
// that the gateway's proxy handled.
type ReportRequest struct {
	ReportOrigin
	Host    string `json:"host"` // empty if the program didn't say
	Address string `json:"address"`
	Port    uint16 `json:"port"`
	// Method and Path are empty if the traffic wasn't decrypted.
	Method  string `json:"method,omitempty"`
	Path    string `json:"path,omitempty"`
	Blocked bool   `json:"blocked"`
	// Reason says why it was blocked, or why an allowed one failed.
	Reason string `json:"reason,omitempty"`
	// Unread says why it stayed encrypted, if the policy asks to read it.
	Unread string    `json:"unread,omitempty"`
	Count  int       `json:"count"`
	First  time.Time `json:"first"`
}

// ReportStep is a workflow step.
type ReportStep struct {
	Index int       `json:"index"`
	Name  string    `json:"name"`
	Start time.Time `json:"start"`
}

// ReportOrigin says which step and process something came from.
type ReportOrigin struct {
	Steps     []int  `json:"steps"`
	Source    Source `json:"source"`
	Method    Method `json:"method,omitempty"`
	Container string `json:"container,omitempty"`
	Image     string `json:"image,omitempty"`
	Program   string `json:"program"`
	Args      string `json:"args,omitempty"`
}

// ReportConnection is one or more connections by the same program in the same
// step to the same place.
type ReportConnection struct {
	ReportOrigin
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     uint16 `json:"port,omitempty"`
	// Hosts are the names that the program gave when it connected, if the
	// gateway saw that. Otherwise they are names that the same program or step
	// looked up and that have this address.
	Hosts    []string  `json:"hosts"`
	Internal bool      `json:"internal"`
	Blocked  bool      `json:"blocked"` // all of them
	Count    int       `json:"count"`
	First    time.Time `json:"first"`
}

// ReportAlert is an alert.
type ReportAlert struct {
	ReportOrigin
	// Chain are the names of the programs that led to it, from the step's first
	// one on.
	Chain   []string  `json:"chain,omitempty"`
	Name    string    `json:"name"`
	High    bool      `json:"high"`
	Detail  string    `json:"detail,omitempty"`
	Blocked bool      `json:"blocked"` // the attempt failed
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	// Expected is the policy's reason why the alert is normal, or empty.
	Expected string `json:"expected,omitempty"`
}

// Report summarizes everything recorded so far. It gives up on finding the
// programs behind traffic that hasn't been matched to one yet.
func (m *Monitor) Report(now time.Time) *Report { return m.report(now, true) }

// Partial is like Report, but leaves such traffic for later.
func (m *Monitor) Partial(now time.Time) *Report { return m.report(now, false) }

func (m *Monitor) report(now time.Time, final bool) *Report {
	m.unseen(now)
	steps := m.log.Steps()

	m.mu.Lock()
	defer m.mu.Unlock()
	r := &Report{
		Version:        1,
		Mode:           policy.ModeMonitor,
		Started:        m.start,
		Finished:       now,
		Gaps:           slices.Clone(m.gaps),
		Steps:          []ReportStep{},
		Policy:         m.policy,
		Lookups:        []ReportLookup{},
		Requests:       []ReportRequest{},
		Connections:    []ReportConnection{},
		Programs:       []ReportProgram{},
		Alerts:         []ReportAlert{},
		ExpectedAlerts: []ReportAlert{},
		Baseline:       m.baseline,
		effective:      m.effective,
	}
	if m.policy != nil {
		r.Mode = m.policy.Mode
	}
	m.flows.sweep(now, final)
	if m.dropped > 0 {
		r.Gaps = append(r.Gaps, "The agent's memory limit was reached, so later activity was not recorded.")
	}
	r.Gaps = append(r.Gaps, m.missingAlerts(final)...)
	if m.unrecorded > 0 {
		r.Gaps = append(r.Gaps, "The job started more different programs than the agent keeps, so some are missing.")
	}
	if len(steps) == 0 {
		r.Gaps = append(r.Gaps, "The runner's log could not be read, so activity can't be matched to steps.")
	}
	if r.Gaps == nil {
		r.Gaps = []string{}
	}
	for _, s := range steps {
		r.Steps = append(r.Steps, ReportStep{s.Index, stepName(s.Name), s.Start})
	}

	names := m.reportLookups(r)
	for i := range r.Lookups {
		if l := &r.Lookups[i]; m.effective != nil && l.FromJob() {
			allowed := l.Name != "" && m.effective.AllowsHost(l.Name)
			l.Allowed = &allowed
		}
	}

	ends := m.reportRequests(r)

	type key struct {
		steps, container, program, protocol string
		source                              Source
		dest                                netip.AddrPort
		blocked                             bool
	}
	index := make(map[key]int)
	conns := make([]*Connection, 0, len(m.connections))
	for _, c := range m.connections {
		conns = append(conns, c)
	}
	slices.SortFunc(conns, func(a, b *Connection) int {
		return cmp.Or(a.First.Compare(b.First), a.Dest.Compare(b.Dest), cmp.Compare(a.Chain[0].ExecID, b.Chain[0].ExecID))
	})
	for _, c := range conns {
		o := m.reportOrigin(c.First, c.Chain)
		hosts, blocked := names.find(c.Chain[0].ExecID, originKey(o), c.Dest.Addr()), false
		if e := ends[reachedKey{c.Chain[0].ExecID, c.Dest}]; e != nil && c.Protocol == "tcp" {
			blocked = e.blocked && !e.allowed
			if len(e.hosts) > 0 {
				hosts = e.hosts
			}
		}
		blocked = blocked || c.Denied
		k := key{stepsKey(o.Steps), o.Container, o.Program, c.Protocol, o.Source, c.Dest, blocked}
		if i, ok := index[k]; ok {
			r.Connections[i].Count += c.Count
			for _, h := range hosts {
				if !slices.Contains(r.Connections[i].Hosts, h) {
					r.Connections[i].Hosts = append(r.Connections[i].Hosts, h)
				}
			}
			continue
		}
		index[k] = len(r.Connections)
		r.Connections = append(r.Connections, ReportConnection{
			ReportOrigin: o,
			Protocol:     c.Protocol,
			Address:      c.Dest.Addr().String(),
			Port:         c.Dest.Port(),
			Hosts:        append([]string{}, hosts...),
			Internal:     internal(c.Dest.Addr()),
			Blocked:      blocked,
			Count:        c.Count,
			First:        c.First,
		})
	}
	m.reportRefused(r)
	m.reportPrograms(r)

	add := func(a ReportAlert) {
		if a.Expected != "" {
			r.ExpectedAlerts = append(r.ExpectedAlerts, a)
		} else {
			r.Alerts = append(r.Alerts, a)
		}
	}
	m.eachAlert(func(a *Alert, o ReportOrigin) { add(m.reportAlert(a, o)) })
	if m.baseline != nil {
		for _, a := range slices.Concat(r.newDestinations(m.baseline.New, policy.AlertNewDestination), r.newPrograms(m.baseline.NewPrograms)) {
			a.Expected = m.effective.Expected(a.Name, "", a.Detail)
			add(a)
		}
	}
	return r
}

// missingAlerts says which alerts aren't in a report. The numbers are only for
// the last one, because each new text is another event for the policy server. It
// gets them through AlertCounts before. m.mu must be held.
func (m *Monitor) missingAlerts(final bool) (out []string) {
	if len(m.unkept) == 0 {
		return nil
	}
	for k, n := range m.unkept {
		if s := "Not kept: " + count(n, "more "+k.name+" alert"); !final {
			continue
		} else if k.expected {
			out = append(out, s+" that the policy expects.")
		} else {
			out = append(out, s+".")
		}
	}
	slices.Sort(out)
	return slices.Insert(out, 0, "The job raised more alerts than the agent keeps, so the details of some are missing.")
}

// eachAlert calls f with each alert that matters, oldest first. m.mu must be
// held.
func (m *Monitor) eachAlert(f func(*Alert, ReportOrigin)) {
	alerts := slices.Collect(maps.Values(m.alerts))
	id := func(a *Alert) string {
		if len(a.Chain) == 0 {
			return ""
		}
		return a.Chain[0].ExecID
	}
	slices.SortFunc(alerts, func(a, b *Alert) int {
		return cmp.Or(a.Time.Compare(b.Time), cmp.Compare(a.Name, b.Name), cmp.Compare(id(a), id(b)), cmp.Compare(a.Detail, b.Detail))
	})
	for _, a := range alerts {
		if o := m.alertOrigin(a); relevant(a, o) {
			f(a, o)
		}
	}
}

func (m *Monitor) reportAlert(a *Alert, o ReportOrigin) ReportAlert {
	r := ReportAlert{ReportOrigin: o, Name: a.Name, High: policy.HighConfidence(a.Name), Detail: a.Detail, Blocked: a.Blocked, Count: a.Count, First: a.Time}
	r.Expected = m.expected(a)
	if o.FromJob() {
		r.Chain = m.chainOf(a.Chain)
	}
	return r
}

func (m *Monitor) alertOrigin(a *Alert) ReportOrigin {
	if len(a.Chain) > 0 {
		return m.reportOrigin(a.Time, a.Chain)
	}
	if steps := m.log.At(a.Time); len(steps) > 0 {
		return ReportOrigin{Steps: steps, Source: SourceStep, Method: MethodTime}
	}
	return ReportOrigin{Steps: []int{}, Source: SourceSystem}
}

// expected returns the policy's reason why an alert is normal, or nothing.
func (m *Monitor) expected(a *Alert) string {
	program := ""
	if len(a.Chain) > 0 {
		program = a.Chain[0].Binary
	}
	return m.effective.Expected(a.Name, program, a.Detail)
}

// AlertCounts returns how many alerts of each name there are, without those that
// the policy expects.
func (m *Monitor) AlertCounts() map[string]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	counts := make(map[string]int)
	m.eachAlert(func(a *Alert, _ ReportOrigin) {
		if m.expected(a) == "" {
			counts[a.Name] += a.Count
		}
	})
	for k, n := range m.unkept {
		if !k.expected {
			counts[k.name] += n
		}
	}
	return counts
}

func (m *Monitor) reportOrigin(t time.Time, chain Chain) ReportOrigin {
	o := m.origin(t, chain)
	r := ReportOrigin{
		Steps:   o.Steps,
		Source:  o.Source,
		Method:  o.Method,
		Program: m.paths.get(chain[0].Binary),
		Args:    chain[0].Args,
	}
	if r.Steps == nil {
		r.Steps = []int{}
	}
	if o.Container != nil {
		r.Container, r.Image = o.Container.Name, o.Container.Image
	}
	return r
}

// FromJob reports whether a step is responsible, rather than the GitHub runner
// or the VM.
func (o ReportOrigin) FromJob() bool {
	return o.Source == SourceStep || o.Source == SourceContainer || o.Source == SourceDocker
}

// relevant drops alerts for things the VM's own services do as part of their
// job, such as runc loading an eBPF program for every container. Reading the
// runner's memory is always reported, whoever does it.
func relevant(a *Alert, o ReportOrigin) bool {
	if a.Name == policy.AlertRunnerMemory || len(a.Chain) == 0 {
		return true
	}
	return o.Source != SourceSystem && o.Source != SourceRunner && !isDaemon(a.Chain[0])
}

// internal reports whether an address can't be reached over the internet.
// 168.63.129.16 is Azure's virtual address for DNS and VM health.
func internal(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() ||
		a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || a == netip.AddrFrom4([4]byte{168, 63, 129, 16})
}

func stepsKey(steps []int) string {
	var b strings.Builder
	for _, s := range steps {
		b.WriteRune(rune(s))
		b.WriteByte(0)
	}
	return b.String()
}

func program(binary string) string {
	if b := path.Base(binary); b != "." && b != "/" {
		return b
	}
	return "unknown"
}
