package monitor

import (
	"cmp"
	"net/netip"
	"slices"
	"time"
)

// Flow identifies a DNS client's socket and the server it asks.
type Flow struct {
	Protocol       string // udp or tcp
	Client, Server netip.AddrPort
}

// Lookup is a DNS query and its answer.
type Lookup struct {
	Time   time.Time
	Flow   Flow
	Name   string // empty if the query could not be read
	Type   string
	Result string // such as NOERROR, or empty if no answer came
	Addrs  []netip.Addr
}

// lookup is one or more lookups of a name by the same process.
type lookup struct {
	Lookup
	count int
	chain Chain // empty if no process was seen
	// askers are processes that had just asked Docker's own DNS server, which
	// passes queries on from the container's address. One for each container.
	askers []Chain
	addrs  map[netip.Addr]bool
}

type lookupKey struct {
	execID, name, typ string
	client            netip.Addr
}

// send is a process sending to a DNS server.
type send struct {
	time  time.Time
	chain Chain
}

const (
	maxLookups  = 50000
	maxSends    = 50000
	maxLookupIP = 256

	// A query arrives here just after the process sent it, but the kernel's
	// event about that can arrive later than the query.
	sendWindow = 2 * time.Second
	// On a busy VM both can be late. An event further away than this is about
	// an earlier use of the same port.
	sendLimit  = 10 * time.Second
	sendAge    = 2 * time.Minute
	pendingAge = time.Minute
	askerAge   = 5 * time.Second
)

// dockerDNS is where containers on their own Docker network send queries.
var dockerDNS = netip.AddrFrom4([4]byte{127, 0, 0, 11})

// lookups matches DNS queries, which show the name, with kernel events, which
// show the process.
type lookups struct {
	sends   map[Flow][]send
	pending map[Flow][]Lookup
	askers  map[string]send // the last query to dockerDNS, by container
	done    map[lookupKey]*lookup
	count   int // entries in sends
	swept   time.Time
}

func newLookups() lookups {
	return lookups{
		sends:   make(map[Flow][]send),
		pending: make(map[Flow][]Lookup),
		askers:  make(map[string]send),
		done:    make(map[lookupKey]*lookup),
	}
}

// DNSSend records that a process sent something to port 53.
func (m *Monitor) DNSSend(t time.Time, chain Chain, flow Flow) {
	if len(chain) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := send{t, m.repair(chain)}
	if flow.Server.Addr() == dockerDNS {
		m.dns.askers[containerOf(chain)] = s
		return
	}
	if m.dns.count >= maxSends {
		m.sweep(t, false)
	}
	if m.dns.count < maxSends {
		m.dns.sends[flow] = append(m.dns.sends[flow], s)
		m.dns.count++
	}
	if len(m.dns.pending[flow]) > 0 {
		m.match(flow, t, false)
	}
}

// Lookup records a DNS query.
func (m *Monitor) Lookup(l Lookup) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dns.pending[l.Flow] = append(m.dns.pending[l.Flow], l)
	m.match(l.Flow, l.Time, false)
	if l.Time.Sub(m.dns.swept) > pendingAge {
		m.sweep(l.Time, false)
	}
}

// containerOf returns the start of the ID of the container a process is in.
func containerOf(chain Chain) string {
	id := ""
	for _, p := range chain {
		if p.Container != "" {
			id = p.Container
		}
	}
	return id
}

// match finds the process behind each pending lookup of a flow. final gives up
// on those without one.
func (m *Monitor) match(flow Flow, now time.Time, final bool) {
	var left []Lookup
	for _, l := range m.dns.pending[flow] {
		var best *send
		var bestGap time.Duration
		for i, s := range m.dns.sends[flow] {
			gap := l.Time.Sub(s.time).Abs()
			if best == nil || gap < bestGap {
				best, bestGap = &m.dns.sends[flow][i], gap
			}
		}
		old := final || now.Sub(l.Time) > pendingAge
		switch {
		case best != nil && (bestGap <= sendWindow || (old && bestGap <= sendLimit)):
			m.addLookup(l, best.chain)
		case old:
			m.addLookup(l, nil)
		default:
			left = append(left, l)
		}
	}
	if len(left) == 0 {
		delete(m.dns.pending, flow)
	} else {
		m.dns.pending[flow] = left
	}
}

// sweep forgets what can no longer match.
func (m *Monitor) sweep(now time.Time, final bool) {
	m.dns.swept = now
	for flow := range m.dns.pending {
		m.match(flow, now, final)
	}
	m.dns.count = 0
	for flow, list := range m.dns.sends {
		list = slices.DeleteFunc(list, func(s send) bool { return now.Sub(s.time) > sendAge })
		if len(list) == 0 {
			delete(m.dns.sends, flow)
			continue
		}
		m.dns.sends[flow] = list
		m.dns.count += len(list)
	}
}

func (m *Monitor) addLookup(l Lookup, chain Chain) {
	key := lookupKey{name: l.Name, typ: l.Type, client: l.Flow.Client.Addr()}
	if len(chain) > 0 {
		key.execID = chain[0].ExecID
	}
	d := m.dns.done[key]
	if d == nil {
		if len(m.dns.done) >= maxLookups {
			m.dropped++
			return
		}
		d = &lookup{Lookup: l, chain: chain, addrs: make(map[netip.Addr]bool)}
		if len(chain) > 0 && isDaemon(chain[0]) {
			for _, s := range m.dns.askers {
				if gap := l.Time.Sub(s.time); gap > -clockSlack && gap < askerAge {
					d.askers = append(d.askers, s.chain)
				}
			}
		}
		m.dns.done[key] = d
	}
	d.count++
	if l.Result == "NOERROR" || d.Result == "" {
		d.Result = l.Result
	}
	for _, a := range l.Addrs {
		if len(d.addrs) < maxLookupIP {
			d.addrs[a] = true
		}
	}
}

// asker returns the process behind a lookup.
func (m *Monitor) asker(l *lookup) Chain {
	if len(l.askers) == 0 {
		return l.chain
	}
	for _, chain := range l.askers {
		if c := m.container(containerOf(chain)); c != nil && slices.Contains(c.Addrs, l.Flow.Client.Addr()) {
			return chain
		}
	}
	if len(l.askers) == 1 {
		return l.askers[0]
	}
	return l.chain
}

// hostnames finds the names that a connection's own process looked up for its
// address, or else those that the same step looked up.
type hostnames struct {
	byProcess map[string]map[netip.Addr][]string
	byStep    map[string]map[netip.Addr][]string
}

func (h *hostnames) add(l *lookup, execID, step string) {
	for a := range l.addrs {
		addName(h.byProcess, execID, a, l.Name)
		addName(h.byStep, step, a, l.Name)
	}
}

func addName(index map[string]map[netip.Addr][]string, key string, a netip.Addr, name string) {
	if key == "" || name == "" {
		return
	}
	if index[key] == nil {
		index[key] = make(map[netip.Addr][]string)
	}
	if !slices.Contains(index[key][a], name) {
		index[key][a] = append(index[key][a], name)
	}
}

func (h *hostnames) find(execID, step string, a netip.Addr) []string {
	if names := h.byProcess[execID][a]; len(names) > 0 {
		return names
	}
	return h.byStep[step][a]
}

// originKey is the same for everything that came from the same place. It is
// empty if the place isn't known.
func originKey(o ReportOrigin) string {
	if len(o.Steps) == 0 && o.Container == "" {
		return ""
	}
	return stepsKey(o.Steps) + "/" + o.Container
}

// reportLookups adds lookups to a report and returns the names they found.
func (m *Monitor) reportLookups(r *Report) *hostnames {
	names := &hostnames{make(map[string]map[netip.Addr][]string), make(map[string]map[netip.Addr][]string)}
	list := make([]*lookup, 0, len(m.dns.done))
	for _, l := range m.dns.done {
		list = append(list, l)
	}
	slices.SortFunc(list, func(a, b *lookup) int {
		return cmp.Or(a.Time.Compare(b.Time), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type), a.Flow.Client.Compare(b.Flow.Client))
	})
	type key struct {
		origin, program, name string
		source                Source
	}
	index := make(map[key]int)
	for _, l := range list {
		o := ReportOrigin{Steps: []int{}, Source: SourceSystem}
		if chain := m.asker(l); len(chain) > 0 {
			o = m.reportOrigin(l.Time, chain)
			names.add(l, chain[0].ExecID, originKey(o))
		}
		k := key{stepsKey(o.Steps) + "/" + o.Container, o.Program, l.Name, o.Source}
		i, ok := index[k]
		if !ok {
			i = len(r.Lookups)
			index[k] = i
			r.Lookups = append(r.Lookups, ReportLookup{ReportOrigin: o, Name: l.Name, Types: []string{}, First: l.Time})
		}
		e := &r.Lookups[i]
		e.Count += l.count
		e.Found = e.Found || len(l.addrs) > 0
		if l.Type != "" && !slices.Contains(e.Types, l.Type) {
			e.Types = append(e.Types, l.Type)
		}
		// One type can exist when another doesn't, so keep the best result.
		if e.Result == "" || l.Result == "NOERROR" {
			e.Result = l.Result
		}
	}
	// The VM's own resolver repeats what programs asked it for.
	asked := make(map[string]bool)
	for _, l := range r.Lookups {
		if !repeats(l) {
			asked[l.Name] = true
		}
	}
	r.Lookups = slices.DeleteFunc(r.Lookups, func(l ReportLookup) bool { return repeats(l) && asked[l.Name] })
	return names
}

func repeats(l ReportLookup) bool {
	return l.Source == SourceSystem && program(l.Program) == "systemd-resolved"
}
