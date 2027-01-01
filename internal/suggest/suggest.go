// Package suggest writes a policy from what earlier jobs of a workflow did.
package suggest

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

const (
	// maxPaths is how many paths are listed for a host before they are shortened.
	maxPaths = 8
	// maxNames is how many steps or programs a comment has.
	maxNames = 3
	// maxNotes is how many entries a list of comments has.
	maxNotes = 100
	// manyNames is how many names below one domain are worth a wildcard.
	manyNames = 5
)

// Job is what is known about an earlier job.
type Job struct {
	Run        string // jobs of one run have the same
	Event      string // what started it, or empty
	Repository string // owner/name, or empty
	Time       time.Time
	Events     []monitor.Event
}

// place is somewhere that jobs went.
type place struct {
	name     string
	runs     map[string]bool
	steps    []string
	programs []string
	used     bool // a request or connection wasn't blocked
	blocked  bool
	methods  []string
	paths    []string
	open     bool // some traffic to it wasn't decrypted
	unread   bool // and couldn't be
	exceeds  bool // a request needs more than every policy allows
}

type places map[string]*place

func (p places) get(name string) *place {
	if p[name] == nil {
		p[name] = &place{name: name, runs: make(map[string]bool)}
	}
	return p[name]
}

func (p places) sorted() []*place {
	return slices.SortedFunc(maps.Values(p), func(a, b *place) int { return compareNames(a.name, b.name) })
}

// compareNames puts names below the same domain together.
func compareNames(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	slices.Reverse(x)
	slices.Reverse(y)
	return cmp.Or(slices.Compare(x, y), strings.Compare(a, b))
}

func add(list *[]string, s string) {
	if s != "" && !slices.Contains(*list, s) {
		*list = append(*list, s)
	}
}

// githubStorage are the storage accounts where GitHub keeps logs and artifacts.
// The agent asks GitHub for their names, and every job can reach them.
var githubStorage = regexp.MustCompile(`^productionresultssa\d+\.blob\.core\.windows\.net$`)

// Policy writes a policy file in monitor mode that allows what jobs did. match
// is nil for a repository's own policy. If list is set, the policy also has the
// programs that steps started.
func Policy(match *policy.Match, jobs []Job, list bool) (string, error) {
	hosts, others, lookups := make(places), make(places), make(places)
	runs := make(map[string]bool)
	started := make(map[string]map[string]bool) // runs by what started them
	var from, to time.Time
	for _, j := range jobs {
		runs[j.Run] = true
		if j.Event != "" {
			if started[j.Event] == nil {
				started[j.Event] = make(map[string]bool)
			}
			started[j.Event][j.Run] = true
		}
		if from.IsZero() || j.Time.Before(from) {
			from = j.Time
		}
		if j.Time.After(to) {
			to = j.Time
		}
		collect(j, hosts, others, lookups)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# ci-guard suggests this from %s, %s to %s.\n", count(len(runs), "run"), from.UTC().Format(time.DateOnly), to.UTC().Format(time.DateOnly))
	if len(started) > 0 {
		var list []string
		for _, e := range slices.Sorted(maps.Keys(started)) {
			list = append(list, fmt.Sprintf("%s (%d)", comment(e), len(started[e])))
		}
		fmt.Fprintf(&b, "# Started by: %s.\n", strings.Join(list, ", "))
	}
	b.WriteString("# Check every line. If a step was malicious in one of these runs, what it used is\n# here too.\nversion: 1\n")
	if match != nil {
		fmt.Fprintf(&b, "match:\n  repository_id: %s\n  workflow_ref: %s\n", strconv.Quote(match.RepositoryID), strconv.Quote(match.WorkflowRef))
		if len(match.EventName) > 0 {
			fmt.Fprintf(&b, "  event_name: [%s]\n", strings.Join(match.EventName, ", "))
		}
		if len(match.Job) > 0 {
			fmt.Fprintf(&b, "  job: [%s]\n", strings.Join(match.Job, ", "))
		}
	}
	b.WriteString("mode: monitor\n")

	var dns, https, storage, invalid, blocked []*place
	for _, p := range hosts.sorted() {
		switch {
		case !p.used:
			blocked = append(blocked, p)
		case githubStorage.MatchString(p.name):
			storage = append(storage, p)
		case !valid(p.name):
			invalid = append(invalid, p)
		case required(p.name):
			// Every policy allows reading from GitHub, and all requests to the
			// hosts that the runner needs.
			if p.exceeds {
				https = append(https, p)
			}
		case len(p.methods) > 0 && !p.open:
			https = append(https, p)
		default:
			dns = append(dns, p)
		}
	}
	if len(dns) == 0 {
		b.WriteString("dns: []\n")
	} else {
		b.WriteString("dns:\n")
	}
	for _, p := range dns {
		fmt.Fprintf(&b, "  - %s # %s\n", p.name, p.note(len(runs)))
	}
	if len(https) > 0 {
		b.WriteString("https:\n")
	}
	for _, p := range https {
		slices.Sort(p.methods)
		fmt.Fprintf(&b, "  - host: %s # %s\n    methods: [%s]\n    paths:\n", p.name, p.note(len(runs)), strings.Join(p.methods, ", "))
		for _, s := range shorten(p.paths) {
			fmt.Fprintf(&b, "      - %s\n", strconv.Quote(s))
		}
	}

	if list {
		b.WriteString(programs(jobs, len(runs)))
	}

	if w := wildcards(dns); len(w) > 0 {
		b.WriteString("\n# A wildcard would be shorter, but it lets a build put data in the names that it\n# looks up, if someone else can create names below the domain:\n")
		for _, s := range w {
			fmt.Fprintf(&b, "#   %s\n", s)
		}
	}
	notes := func(title string, list []*place) {
		if len(list) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n# %s\n", strings.ReplaceAll(title, "\n", "\n# "))
		for i, p := range list {
			if i == maxNotes {
				fmt.Fprintf(&b, "#   and %d more\n", len(list)-i)
				break
			}
			fmt.Fprintf(&b, "#   %s: %s\n", comment(p.name), p.note(len(runs)))
		}
	}
	for _, name := range slices.Collect(maps.Keys(lookups)) {
		if hosts[name] != nil || required(name) || githubStorage.MatchString(name) {
			delete(lookups, name)
		}
	}
	notes("Blocked in every run, so not listed above:", blocked)
	rest := slices.SortedFunc(maps.Values(others), func(a, b *place) int { return strings.Compare(a.name, b.name) })
	notes("Not listed, because enforce mode closes everything but DNS and ports 80 and 443,\nand addresses without a name:", rest)
	notes("Not listed, because these aren't full hostnames:", invalid)
	notes("Looked up, but not used. In enforce mode these names don't exist:", lookups.sorted())
	notes("GitHub's own storage. Every policy allows it:", storage)

	kind := policy.Local
	if match != nil {
		kind = policy.Central
	}
	text := b.String()
	if p, problems := policy.Parse([]byte(text), kind); p == nil {
		return "", policy.Invalid("the suggested policy", problems)
	}
	return text, nil
}

// collect adds what the steps of one job did.
func collect(j Job, hosts, others, lookups places) {
	steps := stepNames(j)
	base := policy.StrictDefault().WithRepository(j.Repository)
	visit := func(p *place, o monitor.ReportOrigin, blocked bool) {
		p.runs[j.Run] = true
		for _, s := range o.Steps {
			add(&p.steps, steps[s])
		}
		if o.Program != "" {
			add(&p.programs, path.Base(o.Program))
		}
		p.used = p.used || !blocked
		p.blocked = p.blocked || blocked
	}
	decrypted := make(map[string]bool)
	for _, e := range j.Events {
		q := e.Request
		if q == nil || !q.FromJob() || q.Host == "" {
			continue
		}
		p := hosts.get(name(q.Host))
		visit(p, q.ReportOrigin, q.Blocked)
		if q.Blocked {
			// The connection was still open, so it doesn't count.
			decrypted[p.name] = true
			continue
		}
		if q.Unread != "" || q.Reason != "" && q.Method == "" {
			// A rule about methods would need what can't be read.
			p.open, p.unread = true, true
		}
		if q.Method == "" {
			continue
		}
		decrypted[p.name] = true
		add(&p.methods, q.Method)
		add(&p.paths, q.Path)
		p.exceeds = p.exceeds || !base.AllowsRequest(p.name, q.Method, q.Path)
	}
	for _, e := range j.Events {
		if c := e.Connection; c != nil && c.FromJob() && !c.Internal && c.Port != 53 {
			port := c.Protocol != "tcp" || (c.Port != 80 && c.Port != 443)
			if port || len(c.Hosts) == 0 {
				at := net.JoinHostPort(cmp.Or(strings.Join(c.Hosts, " or "), c.Address), strconv.Itoa(int(c.Port)))
				if c.Protocol != "tcp" {
					at += "/" + c.Protocol
				}
				visit(others.get(at), c.ReportOrigin, c.Blocked)
				continue
			}
			for _, h := range c.Hosts {
				p := hosts.get(name(h))
				if decrypted[p.name] {
					continue
				}
				visit(p, c.ReportOrigin, c.Blocked)
				p.open = p.open || !c.Blocked
			}
		}
		if l := e.Lookup; l != nil && l.FromJob() && l.Name != "" {
			visit(lookups.get(name(l.Name)), l.ReportOrigin, l.Blocked)
		}
	}
}

func name(host string) string { return strings.ToLower(strings.TrimSuffix(host, ".")) }

func required(host string) bool {
	return slices.ContainsFunc(policy.RequiredHosts, func(p string) bool { return policy.HostMatches(p, host) })
}

func valid(host string) bool {
	p, _ := policy.Parse([]byte("version: 1\ndns: ["+strconv.Quote(host)+"]\n"), policy.Local)
	return p != nil && !strings.Contains(host, "*") && comment(host) == host
}

// note says who used a place.
func (p *place) note(runs int) string {
	var parts []string
	if n := len(p.runs); n < runs {
		s := fmt.Sprintf("only in %d of %d runs", n, runs)
		parts = append(parts, s)
	}
	list := func(names []string) string {
		s := strings.Join(names[:min(len(names), maxNames)], ", ")
		if n := len(names) - maxNames; n > 0 {
			s += fmt.Sprintf(" and %d more", n)
		}
		return s
	}
	if len(p.programs) > 0 {
		parts = append(parts, list(p.programs))
	}
	if len(p.steps) > 0 {
		parts = append(parts, "in "+list(p.steps))
	}
	if p.used && p.blocked {
		parts = append(parts, "sometimes blocked")
	}
	if p.unread && len(p.methods) > 0 {
		parts = append(parts, "not under https, because some requests can't be read")
	}
	return comment(cmp.Or(strings.Join(parts, "; "), "in every run"))
}

// comment makes text safe for a comment and a terminal. A build chooses the
// names of its steps, its programs and the hosts that it looks up.
func comment(s string) string {
	const limit = 200
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n++; n > limit {
			b.WriteString("…")
			break
		}
		if r == ' ' || unicode.IsGraphic(r) && !unicode.IsSpace(r) {
			b.WriteRune(r)
		} else {
			b.WriteRune('\uFFFD')
		}
	}
	return b.String()
}

// shorten turns many paths into a few with wildcards. Secrets were already
// removed from paths, so they get a wildcard there.
func shorten(paths []string) []string {
	var clean []string
	for _, p := range paths {
		if i := strings.IndexFunc(p, func(r rune) bool {
			return r == '*' || r == '%' || r <= ' ' || r == 0x7f || r == 0xFFFD || r == '?' || r == '#'
		}); i >= 0 {
			p = p[:strings.LastIndexByte(p[:i+1], '/')+1] + "*"
		}
		if !strings.HasPrefix(p, "/") {
			p = "/*"
		}
		add(&clean, p)
	}
	depth := 0
	for _, p := range clean {
		depth = max(depth, strings.Count(p, "/"))
	}
	for ; ; depth-- {
		out := covered(clean)
		if len(out) <= maxPaths {
			return out
		}
		for i, p := range out {
			// Keep the first depth-1 parts.
			if parts := strings.Split(p, "/"); len(parts) > depth {
				out[i] = strings.Join(parts[:depth], "/") + "/*"
			}
		}
		clean = out
	}
}

// covered sorts patterns and removes those that others cover.
func covered(list []string) (out []string) {
	for i, p := range list {
		if !slices.ContainsFunc(list, func(o string) bool {
			prefix, wildcard := strings.CutSuffix(o, "*")
			return o != p && wildcard && strings.HasPrefix(p, prefix)
		}) && slices.Index(list, p) == i {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

// wildcards lists the domains that have many of the names.
func wildcards(list []*place) (out []string) {
	below := make(map[string]int)
	for _, p := range list {
		if _, parent, ok := strings.Cut(p.name, "."); ok && strings.Contains(parent, ".") {
			below[parent]++
		}
	}
	for _, d := range slices.SortedFunc(maps.Keys(below), compareNames) {
		if below[d] >= manyNames {
			out = append(out, fmt.Sprintf("*.%s for %d names", d, below[d]))
		}
	}
	return out
}

func count(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}
