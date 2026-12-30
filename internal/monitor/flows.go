package monitor

import (
	"net/netip"
	"slices"
	"time"
)

// Flow identifies a program's socket and the server it contacts.
type Flow struct {
	Protocol       string // udp or tcp
	Client, Server netip.AddrPort
}

// send is a process sending something, such as a DNS query or the start of a
// connection.
type send struct {
	time  time.Time
	chain Chain
}

// waiting is something that the gateway saw, before its process is known.
type waiting struct {
	time time.Time
	// found gets the process, or nil if there is none.
	found func(chain Chain)
}

const (
	maxSends = 50000

	// The gateway sees traffic just after the process sent it, but the kernel's
	// event about that can arrive later.
	sendWindow = 2 * time.Second
	// On a busy VM both can be late. An event further away than this is about
	// an earlier use of the same port.
	sendLimit  = 10 * time.Second
	sendAge    = 2 * time.Minute
	pendingAge = time.Minute
)

// flows matches what the gateway saw, which has names, with kernel events,
// which have the process.
type flows struct {
	sends   map[Flow][]send
	pending map[Flow][]waiting
	count   int // entries in sends
	swept   time.Time
}

func newFlows() flows {
	return flows{sends: make(map[Flow][]send), pending: make(map[Flow][]waiting)}
}

// send records a process that sent something.
func (f *flows) send(flow Flow, s send) {
	if f.count >= maxSends {
		f.sweep(s.time, false)
	}
	if f.count < maxSends {
		f.sends[flow] = append(f.sends[flow], s)
		f.count++
	}
	if len(f.pending[flow]) > 0 {
		f.match(flow, s.time, false)
	}
}

// find looks for the process that sent something at a time, now or later.
func (f *flows) find(flow Flow, t time.Time, found func(Chain)) {
	f.pending[flow] = append(f.pending[flow], waiting{t, found})
	f.match(flow, t, false)
	if t.Sub(f.swept) > pendingAge {
		f.sweep(t, false)
	}
}

// match finds the process behind each pending entry of a flow. final gives up
// on those without one.
func (f *flows) match(flow Flow, now time.Time, final bool) {
	var left []waiting
	for _, w := range f.pending[flow] {
		var best *send
		var bestGap time.Duration
		for i, s := range f.sends[flow] {
			gap := w.time.Sub(s.time).Abs()
			if best == nil || gap < bestGap {
				best, bestGap = &f.sends[flow][i], gap
			}
		}
		old := final || now.Sub(w.time) > pendingAge
		switch {
		case best != nil && (bestGap <= sendWindow || (old && bestGap <= sendLimit)):
			w.found(best.chain)
		case old:
			w.found(nil)
		default:
			left = append(left, w)
		}
	}
	if len(left) == 0 {
		delete(f.pending, flow)
	} else {
		f.pending[flow] = left
	}
}

// sweep forgets what can no longer match.
func (f *flows) sweep(now time.Time, final bool) {
	f.swept = now
	for flow := range f.pending {
		f.match(flow, now, final)
	}
	f.count = 0
	for flow, list := range f.sends {
		list = slices.DeleteFunc(list, func(s send) bool { return now.Sub(s.time) > sendAge })
		if len(list) == 0 {
			delete(f.sends, flow)
			continue
		}
		f.sends[flow] = list
		f.count += len(list)
	}
}
