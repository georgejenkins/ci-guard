package monitor

import (
	"cmp"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/georgejenkins/musical-spork/internal/policy"
)

// Report is what the agent observed, ready to show or store.
type Report struct {
	Version  int       `json:"version"`
	Mode     string    `json:"mode"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	// Gaps say what the report may be missing. Empty means that nothing is
	// known to be missing since Started.
	Gaps        []string           `json:"gaps"`
	Steps       []ReportStep       `json:"steps"`
	Connections []ReportConnection `json:"connections"`
	Alerts      []ReportAlert      `json:"alerts"`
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
	Protocol string    `json:"protocol"`
	Address  string    `json:"address"`
	Port     uint16    `json:"port,omitempty"`
	Internal bool      `json:"internal"`
	Count    int       `json:"count"`
	First    time.Time `json:"first"`
}

// ReportAlert is an alert.
type ReportAlert struct {
	ReportOrigin
	Name   string    `json:"name"`
	High   bool      `json:"high"`
	Detail string    `json:"detail,omitempty"`
	Count  int       `json:"count"`
	First  time.Time `json:"first"`
}

// Report summarizes everything recorded so far.
func (m *Monitor) Report(now time.Time) *Report {
	steps := m.log.Steps()

	m.mu.Lock()
	defer m.mu.Unlock()
	r := &Report{
		Version:     1,
		Mode:        string(policy.ModeMonitor),
		Started:     m.start,
		Finished:    now,
		Gaps:        slices.Clone(m.gaps),
		Steps:       []ReportStep{},
		Connections: []ReportConnection{},
		Alerts:      []ReportAlert{},
	}
	if m.dropped > 0 {
		r.Gaps = append(r.Gaps, "The agent's memory limit was reached, so later connections or alerts were not recorded.")
	}
	if len(steps) == 0 {
		r.Gaps = append(r.Gaps, "The runner's log could not be read, so activity can't be matched to steps.")
	}
	if r.Gaps == nil {
		r.Gaps = []string{}
	}
	for _, s := range steps {
		r.Steps = append(r.Steps, ReportStep{s.Index, s.Name, s.Start})
	}

	type key struct {
		steps, container, program, protocol string
		source                              Source
		dest                                netip.AddrPort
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
		k := key{stepsKey(o.Steps), o.Container, o.Program, c.Protocol, o.Source, c.Dest}
		if i, ok := index[k]; ok {
			r.Connections[i].Count += c.Count
			continue
		}
		index[k] = len(r.Connections)
		r.Connections = append(r.Connections, ReportConnection{
			ReportOrigin: o,
			Protocol:     c.Protocol,
			Address:      c.Dest.Addr().String(),
			Port:         c.Dest.Port(),
			Internal:     internal(c.Dest.Addr()),
			Count:        c.Count,
			First:        c.First,
		})
	}

	alerts := make([]*Alert, 0, len(m.alerts))
	for _, a := range m.alerts {
		alerts = append(alerts, a)
	}
	slices.SortFunc(alerts, func(a, b *Alert) int {
		return cmp.Or(a.Time.Compare(b.Time), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Chain[0].ExecID, b.Chain[0].ExecID))
	})
	for _, a := range alerts {
		o := m.reportOrigin(a.Time, a.Chain)
		if !relevant(a, o) {
			continue
		}
		r.Alerts = append(r.Alerts, ReportAlert{
			ReportOrigin: o,
			Name:         a.Name,
			High:         highConfidence(a.Name),
			Detail:       a.Detail,
			Count:        a.Count,
			First:        a.Time,
		})
	}
	return r
}

func (m *Monitor) reportOrigin(t time.Time, chain Chain) ReportOrigin {
	o := m.origin(t, chain)
	r := ReportOrigin{
		Steps:   o.Steps,
		Source:  o.Source,
		Method:  o.Method,
		Program: chain[0].Binary,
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

// relevant drops alerts for things the VM's own services do as part of their
// job, such as runc loading an eBPF program for every container. Reading the
// runner's memory is always reported, whoever does it.
func relevant(a *Alert, o ReportOrigin) bool {
	if a.Name == policy.AlertRunnerMemory {
		return true
	}
	return o.Source != SourceSystem && o.Source != SourceRunner && !isDaemon(a.Chain[0])
}

func highConfidence(name string) bool {
	switch name {
	case policy.AlertRunnerMemory, policy.AlertKernelModule, policy.AlertEBPF:
		return true
	}
	return false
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
