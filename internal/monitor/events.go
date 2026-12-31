package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/georgejenkins/ci-guard/internal/redact"
)

// Event is one entry of a report, as the policy server keeps it. Besides ID,
// only one field is set.
type Event struct {
	// ID stays the same when an entry changes, for example because its count
	// went up. The last one is the one that counts.
	ID         string            `json:"id,omitempty"`
	Step       *ReportStep       `json:"step,omitempty"`
	Alert      *ReportAlert      `json:"alert,omitempty"`
	Connection *ReportConnection `json:"connection,omitempty"`
	Request    *ReportRequest    `json:"request,omitempty"`
	Lookup     *ReportLookup     `json:"lookup,omitempty"`
	Program    *ReportProgram    `json:"program,omitempty"`
	// Gap says what the events may be missing.
	Gap string `json:"gap,omitempty"`
}

// Baseline compares a job with earlier runs of its workflow.
type Baseline struct {
	// Runs is how many runs it is made from, and Needed how many it takes
	// before new destinations raise an alert.
	Runs   int `json:"runs"`
	Needed int `json:"needed"`
	// New are the destinations of this job that no earlier run used.
	New []string `json:"new,omitempty"`
	// ProgramRuns is how many runs of them told which programs they started,
	// and NewPrograms are those of this job that none of them did.
	ProgramRuns int      `json:"program_runs"`
	NewPrograms []string `json:"new_programs,omitempty"`
}

// Events lists a report's entries, the most important ones first. It leaves out
// traffic that began after a time, because its names may not be known yet.
func (r *Report) Events(until time.Time) []Event {
	var out []Event
	for _, a := range slices.Concat(r.Alerts, r.ExpectedAlerts) {
		out = append(out, Event{ID: id("alert", a.Name, a.Detail, a.Program, a.Container, a.Blocked, a.First), Alert: &a})
	}
	for _, g := range r.Gaps {
		out = append(out, Event{ID: id("gap", g), Gap: g})
	}
	for i := range r.Steps {
		out = append(out, Event{ID: id("step", i), Step: &r.Steps[i]})
	}
	for i := range r.Connections {
		if c := &r.Connections[i]; c.First.Before(until) {
			out = append(out, Event{ID: id("connection", c.Program, c.Container, c.Protocol, c.Address, c.Port, c.Blocked, c.First), Connection: c})
		}
	}
	for i := range r.Requests {
		if q := &r.Requests[i]; q.First.Before(until) {
			out = append(out, Event{ID: id("request", q.Program, q.Container, q.Host, q.Address, q.Port, q.Method, q.Path, q.Reason, q.Blocked, q.First), Request: q})
		}
	}
	for i := range r.Lookups {
		if l := &r.Lookups[i]; l.First.Before(until) {
			out = append(out, Event{ID: id("lookup", l.Program, l.Container, l.Name, l.First), Lookup: l})
		}
	}
	for i := range r.Programs {
		if p := &r.Programs[i]; p.First.Before(until) {
			out = append(out, Event{ID: id("program", p.Program, p.StartedBy, p.Container, p.First), Program: p})
		}
	}
	return out
}

func id(parts ...any) string {
	h := sha256.New()
	for _, p := range parts {
		if t, ok := p.(time.Time); ok {
			p = t.UnixNano()
		}
		fmt.Fprintf(h, "%v\x00", p)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// counter returns the event's count, or nil if it has none.
func (e *Event) counter() *int {
	switch {
	case e.Alert != nil:
		return &e.Alert.Count
	case e.Connection != nil:
		return &e.Connection.Count
	case e.Request != nil:
		return &e.Request.Count
	case e.Lookup != nil:
		return &e.Lookup.Count
	case e.Program != nil:
		return &e.Program.Count
	}
	return nil
}

// Steps returns the numbers of the steps that the event is about.
func (e *Event) Steps() []int {
	switch {
	case e.Step != nil:
		return []int{e.Step.Index}
	case e.Alert != nil:
		return e.Alert.Steps
	case e.Connection != nil:
		return e.Connection.Steps
	case e.Request != nil:
		return e.Request.Steps
	case e.Lookup != nil:
		return e.Lookup.Steps
	case e.Program != nil:
		return e.Program.Steps
	}
	return nil
}

// Version returns the event's count, and a hash of the rest of it.
func (e *Event) Version() (count int, rest [32]byte) {
	n := e.counter()
	if n != nil {
		count, *n = *n, 0
		defer func() { *n = count }()
	}
	data, _ := json.Marshal(e)
	return count, sha256.Sum256(data)
}

const (
	maxEventText = 1000 // bytes
	maxEventList = 100
)

var eventID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// Clean limits what an event can hold. It returns false if it isn't one.
func (e *Event) Clean() bool {
	set := 0
	for _, is := range []bool{e.Step != nil, e.Alert != nil, e.Connection != nil, e.Request != nil, e.Lookup != nil, e.Program != nil, e.Gap != ""} {
		if is {
			set++
		}
	}
	if set != 1 || !eventID.MatchString(e.ID) {
		return false
	}
	cut(reflect.ValueOf(e).Elem())
	return true
}

func cut(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			cut(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				cut(v.Field(i))
			}
		}
	case reflect.Slice:
		if v.Len() > maxEventList {
			v.SetLen(maxEventList)
		}
		for i := range v.Len() {
			cut(v.Index(i))
		}
	case reflect.String:
		if s := v.String(); len(s) > maxEventText || !utf8.ValidString(s) {
			v.SetString(strings.ToValidUTF8(s[:min(len(s), maxEventText)], ""))
		}
	}
}

// use is one place that a job's step went to.
type use struct {
	ReportOrigin
	name    string
	first   time.Time
	blocked bool
}

// uses lists where the job's steps went before a time, named as in a baseline.
func (r *Report) uses(until time.Time) (out []use) {
	add := func(o ReportOrigin, name string, first time.Time, blocked bool) {
		if name != "" && first.Before(until) {
			out = append(out, use{o, name, first, blocked})
		}
	}
	host := func(name string) string {
		if r.effective != nil {
			return r.effective.Destination(name)
		}
		return name
	}
	for _, c := range r.Connections {
		if c.Internal || c.Port == 53 || !c.FromJob() {
			continue
		}
		for _, h := range c.Hosts {
			add(c.ReportOrigin, host(h), c.First, c.Blocked)
		}
		if len(c.Hosts) == 0 {
			add(c.ReportOrigin, place(c.Protocol, c.Address, c.Port), c.First, c.Blocked)
		}
	}
	for _, q := range r.Requests {
		if !q.FromJob() {
			continue
		}
		if q.Host != "" {
			add(q.ReportOrigin, host(q.Host), q.First, q.Blocked)
		} else {
			add(q.ReportOrigin, place("tcp", q.Address, q.Port), q.First, q.Blocked)
		}
	}
	for _, l := range r.Lookups {
		if l.FromJob() && l.Name != "" {
			add(l.ReportOrigin, host(l.Name), l.First, l.Blocked)
		}
	}
	return out
}

// place names a destination that has no hostname.
func place(protocol, address string, port uint16) string {
	if port == 0 {
		return address + "/" + protocol
	}
	s := net.JoinHostPort(address, strconv.Itoa(int(port)))
	if protocol != "tcp" {
		s += "/" + protocol
	}
	return s
}

// Destinations lists where the job's steps went before a time, as a baseline
// does.
func (r *Report) Destinations(until time.Time) (out []string) {
	seen := make(map[string]bool)
	for _, u := range r.uses(until) {
		if !seen[u.name] {
			seen[u.name] = true
			out = append(out, u.name)
		}
	}
	return out
}

// uncut is a step's name that has a commit ID in it, which isn't a secret.
var uncut = regexp.MustCompile(`^((Pre|Post|Run|Post Run) )?[\w.-]+(/[\w.-]+)+@[0-9a-f]{40}$`)

// stepName removes secrets from a step's name. A step without a name has its
// command for one.
func stepName(s string) string {
	if uncut.MatchString(s) {
		return s
	}
	return redact.Text(s)
}

// newDestinations returns an alert for each destination that the baseline
// doesn't have.
func (r *Report) newDestinations(list []string, name string) (out []ReportAlert) {
	if len(list) == 0 {
		return nil
	}
	first := make(map[string]use)
	for _, u := range r.uses(r.Finished) {
		if old, ok := first[u.name]; !ok || u.first.Before(old.first) {
			first[u.name] = u
		}
	}
	for _, d := range list {
		if u, ok := first[d]; ok {
			out = append(out, ReportAlert{ReportOrigin: u.ReportOrigin, Name: name, Detail: d, Blocked: u.blocked, Count: 1, First: u.first})
		}
	}
	slices.SortStableFunc(out, func(a, b ReportAlert) int { return a.First.Compare(b.First) })
	return out
}
