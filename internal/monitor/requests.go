package monitor

import (
	"cmp"
	"net/netip"
	"slices"
	"time"
)

// Request is a connection to port 80 or 443 that the gateway handled, or one
// HTTP request on it if the gateway could read that.
type Request struct {
	Time time.Time
	// Opened is when the connection began. One connection can carry requests
	// for a long time.
	Opened       time.Time
	Flow         Flow
	Host         string // empty if the program didn't say
	Method, Path string // empty if the traffic wasn't decrypted
	Blocked      bool
	// Reason says why it was blocked, or why an allowed one failed. An allowed
	// one is recorded before that.
	Reason string
	// Unread says why the requests on a connection stayed encrypted, although
	// the policy asks to read them.
	Unread string
}

// Refused is a packet that the gateway's firewall refused.
type Refused struct {
	Time     time.Time
	Protocol string
	Server   netip.AddrPort
}

// request is one or more similar requests from the same process.
type request struct {
	Request
	count int
	chain Chain // empty if no process was seen
}

type requestKey struct {
	execID, host, method, path, reason, unread string
	server                                     netip.AddrPort
	blocked                                    bool
}

type openedKey struct {
	flow   Flow
	opened time.Time
}

type requests struct {
	done map[requestKey]*request
	// opened remembers who made a connection, for its later requests.
	opened map[openedKey]Chain
}

type refusedKey struct {
	protocol string
	server   netip.AddrPort
}

type refused struct {
	first time.Time
	count int
}

const (
	maxRequests = 50000
	maxOpened   = 100000
	maxRefused  = 20000
)

func newRequests() requests {
	return requests{done: make(map[requestKey]*request), opened: make(map[openedKey]Chain)}
}

// proxied reports whether the gateway's proxy handles a port.
func proxied(port uint16) bool { return port == 80 || port == 443 }

// Request records a request.
func (m *Monitor) Request(r Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := openedKey{r.Flow, r.Opened}
	if chain, ok := m.web.opened[key]; ok {
		m.addRequest(r, chain)
		return
	}
	m.flows.find(r.Flow, r.Opened, func(chain Chain) {
		if len(chain) > 0 && len(m.web.opened) < maxOpened {
			m.web.opened[key] = chain
		}
		m.addRequest(r, chain)
	})
}

func (m *Monitor) addRequest(r Request, chain Chain) {
	key := requestKey{host: r.Host, method: r.Method, path: r.Path, reason: r.Reason, unread: r.Unread, blocked: r.Blocked, server: r.Flow.Server}
	if len(chain) > 0 {
		key.execID = chain[0].ExecID
	}
	if d := m.web.done[key]; d != nil {
		d.count++
		return
	}
	if len(m.web.done) >= maxRequests {
		m.dropped++
		return
	}
	m.web.done[key] = &request{Request: r, count: 1, chain: chain}
}

// Refuse records a packet that the firewall refused.
func (m *Monitor) Refuse(r Refused) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := refusedKey{r.Protocol, r.Server}
	if d := m.refused[key]; d != nil {
		d.count++
	} else if len(m.refused) < maxRefused {
		m.refused[key] = &refused{r.Time, 1}
	} else {
		m.dropped++
	}
}

// reached says how a process's connections to one place ended.
type reached struct {
	hosts            []string
	allowed, blocked bool
}

type reachedKey struct {
	execID string
	server netip.AddrPort
}

// reportRequests adds requests to a report, and returns what became of the
// connections that they used.
func (m *Monitor) reportRequests(r *Report) map[reachedKey]*reached {
	list := make([]*request, 0, len(m.web.done))
	for _, q := range m.web.done {
		list = append(list, q)
	}
	slices.SortFunc(list, func(a, b *request) int {
		return cmp.Or(a.Time.Compare(b.Time), a.Flow.Client.Compare(b.Flow.Client), cmp.Compare(a.Host, b.Host), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.Unread, b.Unread))
	})
	type key struct {
		origin, program                    string
		source                             Source
		address                            netip.Addr // only if there is no host
		port                               uint16
		host, method, path, reason, unread string
		blocked                            bool
	}
	index := make(map[key]int)
	ends := make(map[reachedKey]*reached)
	for _, q := range list {
		o := ReportOrigin{Steps: []int{}, Source: SourceSystem}
		end := reachedKey{server: q.Flow.Server}
		if len(q.chain) > 0 {
			o = m.reportOrigin(q.Opened, q.chain)
			end.execID = q.chain[0].ExecID
		}
		if ends[end] == nil {
			ends[end] = new(reached)
		}
		e := ends[end]
		e.blocked, e.allowed = e.blocked || q.Blocked, e.allowed || !q.Blocked
		if q.Host != "" && !q.Blocked && !slices.Contains(e.hosts, q.Host) {
			e.hosts = append(e.hosts, q.Host)
		}

		k := key{
			origin: stepsKey(o.Steps) + "/" + o.Container, program: o.Program, source: o.Source,
			port: q.Flow.Server.Port(), host: q.Host, method: q.Method, path: q.Path, reason: q.Reason, unread: q.Unread, blocked: q.Blocked,
		}
		if q.Host == "" {
			k.address = q.Flow.Server.Addr()
		}
		if i, ok := index[k]; ok {
			r.Requests[i].Count += q.count
			continue
		}
		index[k] = len(r.Requests)
		r.Requests = append(r.Requests, ReportRequest{
			ReportOrigin: o, Host: q.Host, Address: q.Flow.Server.Addr().String(), Port: q.Flow.Server.Port(),
			Method: q.Method, Path: q.Path, Blocked: q.Blocked, Reason: q.Reason, Unread: q.Unread, Count: q.count, First: q.Time,
		})
	}
	return ends
}

// reportRefused marks the connections that the firewall refused. It adds those
// that Tetragon doesn't show, such as packets from raw sockets.
func (m *Monitor) reportRefused(r *Report) {
	seen := make(map[refusedKey]bool)
	for i := range r.Connections {
		c := &r.Connections[i]
		a, _ := netip.ParseAddr(c.Address)
		k := refusedKey{c.Protocol, netip.AddrPortFrom(a, c.Port)}
		seen[k] = true
		c.Blocked = c.Blocked || m.refused[k] != nil
	}
	var rest []ReportConnection
	for k, d := range m.refused {
		if seen[k] {
			continue
		}
		o := ReportOrigin{Steps: m.log.At(d.first), Source: SourceStep, Method: MethodTime}
		// The VM's clock service opened its socket before Tetragon was there. What
		// a step sends to this port, Tetragon shows.
		if o.Steps == nil || (k.protocol == "udp" && k.server.Port() == 123) {
			o = ReportOrigin{Steps: []int{}, Source: SourceSystem}
		}
		rest = append(rest, ReportConnection{
			ReportOrigin: o, Protocol: k.protocol, Address: k.server.Addr().String(), Port: k.server.Port(),
			Hosts: []string{}, Internal: internal(k.server.Addr()), Blocked: true, Count: d.count, First: d.first,
		})
	}
	slices.SortFunc(rest, func(a, b ReportConnection) int {
		return cmp.Or(a.First.Compare(b.First), cmp.Compare(a.Address, b.Address), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol))
	})
	r.Connections = append(r.Connections, rest...)
}
