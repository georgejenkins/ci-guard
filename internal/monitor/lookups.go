package monitor

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Lookup is a DNS query and its answer.
type Lookup struct {
	Time   time.Time
	Flow   Flow
	Name   string // empty if the query could not be read
	Type   string
	Result string // such as NOERROR, or empty if no answer came
	Addrs  []netip.Addr
	// Blocked is true if the gateway said that the name doesn't exist.
	Blocked bool
}

// lookup is one or more lookups of a name by the same process.
type lookup struct {
	Lookup
	count int
	chain Chain // empty if no process was seen
	// askers are processes that had just asked Docker's own DNS server, which
	// passes queries on from the container's address. One for each container.
	askers []send
	addrs  map[netip.Addr]bool
}

type lookupKey struct {
	execID, name, typ string
	client            netip.Addr
}

const (
	maxLookups  = 50000
	maxLookupIP = 256
	askerAge    = 5 * time.Second
	askerDelay  = 500 * time.Millisecond
	askerMargin = 100 * time.Millisecond
	maxRecent   = 200
)

// dockerDNS is where containers on their own Docker network send queries.
var dockerDNS = netip.AddrFrom4([4]byte{127, 0, 0, 11})

// lookups holds DNS queries and who made them.
type lookups struct {
	askers map[string]send // the last query to dockerDNS, by container
	recent []*lookup       // the last ones that the Docker daemon made
	done   map[lookupKey]*lookup
}

func newLookups() lookups {
	return lookups{askers: make(map[string]send), done: make(map[lookupKey]*lookup)}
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
		// The daemon's lookup may have been seen first.
		for _, l := range m.dns.recent {
			l.askedBy(s)
		}
		return
	}
	m.flows.send(flow, s)
}

// Lookup records a DNS query.
func (m *Monitor) Lookup(l Lookup) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.flows.find(l.Flow, l.Time, func(chain Chain) { m.addLookup(l, chain) })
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
				d.askedBy(s)
			}
			if len(m.dns.recent) >= maxRecent {
				m.dns.recent = slices.Delete(m.dns.recent, 0, maxRecent/2)
			}
			m.dns.recent = append(m.dns.recent, d)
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

// askedBy records a process that may be behind a lookup by the Docker daemon.
func (l *lookup) askedBy(s send) {
	if gap := l.Time.Sub(s.time); gap <= -clockSlack || gap >= askerAge {
		return
	}
	id := containerOf(s.chain)
	i := slices.IndexFunc(l.askers, func(old send) bool { return containerOf(old.chain) == id })
	if i < 0 {
		l.askers = append(l.askers, s)
	} else if !s.time.After(l.Time) {
		l.askers[i] = s
	}
}

// asker returns the process behind a lookup.
func (m *Monitor) asker(l *lookup) Chain {
	if len(l.askers) == 0 {
		return l.chain
	}
	for _, s := range l.askers {
		if c := m.container(containerOf(s.chain)); c != nil && slices.Contains(c.Addrs, l.Flow.Client.Addr()) {
			return s.chain
		}
	}
	// Docker may ask from the VM's own address. It passes a query on at once, so
	// the last to ask is the one, unless another asked at about the same time.
	var before []send
	for _, s := range l.askers {
		if s.time.Before(l.Time.Add(askerMargin)) {
			before = append(before, s)
		}
	}
	slices.SortFunc(before, func(a, b send) int { return b.time.Compare(a.time) })
	if len(before) == 1 || (len(before) > 1 && l.Time.Sub(before[0].time) < askerDelay && before[0].time.Sub(before[1].time) > askerMargin) {
		return before[0].chain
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
		e.Inside = e.Inside || l.inside()
		e.Blocked = e.Blocked || l.Blocked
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

// inside reports whether a name led only to the VM itself, although it isn't one
// that always does.
func (l *lookup) inside() bool {
	if len(l.addrs) == 0 || !strings.Contains(l.Name, ".") || strings.HasSuffix(l.Name, ".localhost") {
		return false
	}
	for a := range l.addrs {
		if !a.IsLoopback() {
			return false
		}
	}
	return true
}

func repeats(l ReportLookup) bool {
	// The second is GitHub's, on some hosted runners.
	return l.Source == SourceSystem && (program(l.Program) == "systemd-resolved" || strings.HasPrefix(l.Program, "/opt/hca/"))
}
