package monitor

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

// maxSummary keeps the summary under GitHub's limit of 1 MiB per step.
const maxSummary = 900 << 10

const maxRows = 200

// maxListed is how many programs are shown for a step.
const maxListed = 60

var alertText = map[string]string{
	policy.AlertRunnerMemory:       "Accessed the memory of the GitHub runner, which holds the job's secrets",
	policy.AlertProcessMemory:      "Accessed another process's memory",
	policy.AlertProcessEnvironment: "Read another process's environment variables",
	policy.AlertEBPF:               "Loaded an eBPF program into the kernel",
	policy.AlertKernelModule:       "Loaded a kernel module",
	policy.AlertCredentials:        "Opened a credential file",
	policy.AlertRawSocket:          "Opened a raw network socket",
	policy.AlertTampering:          "Interfered with ci-guard",

	policy.AlertActionChanged:  "Changed an action or a runner program that later steps use",
	policy.AlertSourceChanged:  "Changed a source file after it was checked out",
	policy.AlertNewDestination: "Used a destination that earlier runs didn't",
	policy.AlertNewProgram:     "Started a program that earlier runs didn't",
	policy.AlertRootGained:     "Ran a program as root, although the policy doesn't allow that",
	policy.AlertHiddenProgram:  "Ran a program in a way that hides what it is",
	policy.AlertRiskySetting:   "Left a setting that changes what later steps run or trust",

	policy.AlertProgramNotAllowed: "Started a program that the policy doesn't allow",
	policy.AlertKernelFeature:     "Used a part of the kernel that the policy turns off",
}

// Markdown writes the job summary. Everything that comes from the job is
// escaped, because a step chooses its own names, paths and arguments.
func (r *Report) Markdown() string {
	var b strings.Builder
	b.WriteString("## ci-guard: network activity\n\n")
	external := 0
	for _, c := range r.Connections {
		if !c.Internal && !c.Blocked && c.FromJob() {
			external++
		}
	}
	blocked := r.blocked()
	switch {
	case r.Mode == policy.ModeEnforce:
		fmt.Fprintf(&b, "Enforce mode: ci-guard blocked %s.", count(len(blocked), "destination"))
	case len(blocked) > 0:
		fmt.Fprintf(&b, "Monitor mode: only the central blocklist blocks, and it blocked %s.", count(len(blocked), "destination"))
	default:
		b.WriteString("Monitor mode: nothing was blocked.")
	}
	fmt.Fprintf(&b, " Steps reached %s on the internet and raised %s.\n\n", count(external, "destination"), count(len(r.Alerts), "alert"))
	r.policyText(&b)

	if len(r.Gaps) > 0 {
		b.WriteString("> [!WARNING]\n> **This report is incomplete.**\n")
		for _, g := range r.Gaps {
			fmt.Fprintf(&b, "> - %s\n", text(g))
		}
		b.WriteString("\n")
	}

	if len(r.Alerts) > 0 {
		b.WriteString("### Alerts\n\n")
		r.alertTable(&b, r.Alerts, false)
	}
	if n := len(r.ExpectedAlerts); n > 0 {
		fmt.Fprintf(&b, "<details><summary>Alerts that the policy expects (%d)</summary>\n\n", n)
		r.alertTable(&b, r.ExpectedAlerts, true)
		b.WriteString("</details>\n\n")
	}

	r.blockedTables(&b, blocked)

	var jobs, rest []ReportConnection
	for _, c := range r.Connections {
		if c.Blocked {
			continue // in the table above
		}
		if c.FromJob() {
			jobs = append(jobs, c)
		} else {
			rest = append(rest, c)
		}
	}
	b.WriteString("### Connections by step\n\n")
	if len(jobs) == 0 {
		b.WriteString("None recorded.\n\n")
	} else {
		slices.SortStableFunc(jobs, func(a, b ReportConnection) int { return slices.Compare(a.Steps, b.Steps) })
		b.WriteString("| Step | Program | Destination |\n| --- | --- | --- |\n")
		for i, c := range jobs {
			if i == maxRows || b.Len() > maxSummary/2 {
				fmt.Fprintf(&b, "\n%s not shown.\n", count(len(jobs)-i, "more connection"))
				break
			}
			fmt.Fprintf(&b, "| %s | %s | %s%s |\n", r.stepNames(c.ReportOrigin), where(c.ReportOrigin), destination(c), times(c.Count))
		}
		b.WriteString("\n")
	}

	r.requestTables(&b)
	r.lookupTables(&b)
	r.programTable(&b)

	if len(rest) > 0 {
		fmt.Fprintf(&b, "<details><summary>GitHub runner and VM services (%d)</summary>\n\n| Program | Destination |\n| --- | --- |\n", len(rest))
		for i, c := range rest {
			if i == maxRows {
				fmt.Fprintf(&b, "\n%s not shown.\n", count(len(rest)-maxRows, "more connection"))
				break
			}
			fmt.Fprintf(&b, "| %s | %s%s |\n", code(program(c.Program)), destination(c), times(c.Count))
		}
		b.WriteString("\n</details>\n\n")
	}

	b.WriteString("<details><summary>What this report covers</summary>\n\n")
	fmt.Fprintf(&b, "- Monitoring started at %s. Earlier activity, such as starting service containers, is not included.\n", r.Started.UTC().Format("15:04:05 UTC"))
	b.WriteString("- Connections to `127.0.0.1` are left out.\n")
	if list := r.inside(); len(list) > 0 {
		fmt.Fprintf(&b, "- Connections to %s are left out too, because a DNS server on the VM said that it is the VM itself. On some hosted runners, GitHub has a proxy for `api.github.com` there.\n", names(list, 5))
	}
	if len(r.Requests) > 0 {
		b.WriteString("- A hostname is the one that the program gave when it connected. For ports other than 80 and 443, it is one that the same program or step looked up for that address.\n")
	} else {
		b.WriteString("- A hostname is one that the same program or step looked up for that address. A program can still connect for a different name.\n")
	}
	if r.reads() {
		b.WriteString("- Only the method, host and path of a request are recorded, never its query string, headers or body.\n")
	}
	if base := r.Baseline; base != nil && base.Runs < base.Needed {
		fmt.Fprintf(&b, "- Destinations that are new to this workflow raise an alert once %s have finished. So far it is %d.\n", count(base.Needed, "run"), base.Runs)
	}
	if base := r.Baseline; base != nil && base.ProgramRuns < base.Needed {
		fmt.Fprintf(&b, "- Programs that are new to this workflow raise an alert once %s have recorded theirs. So far it is %d.\n", count(base.Needed, "run"), base.ProgramRuns)
	}
	b.WriteString("- A program is listed by its path. Versions and random names in it are shown as `*`.\n")
	b.WriteString("- Lookups that a program encrypts, such as DNS over HTTPS, are not recorded.\n")
	b.WriteString("- A step marked “likely” was matched by time, not by its processes.\n")
	if r.Mode == policy.ModeEnforce {
		b.WriteString("- The rules run inside the VM. They hold as long as no step becomes root.\n\n</details>\n")
	} else {
		b.WriteString("- Any step that can use `sudo` or Docker could switch monitoring off, so treat this as visibility, not protection.\n\n</details>\n")
	}

	if b.Len() > maxSummary {
		return "## ci-guard: network activity\n\nThe report is too large to show here.\n"
	}
	return b.String()
}

// alertTable lists alerts, with the policy's reasons if it expects them.
func (r *Report) alertTable(b *strings.Builder, list []ReportAlert, expected bool) {
	column, line := "", ""
	if expected {
		column, line = " Reason |", " --- |"
	}
	fmt.Fprintf(b, "| Alert | Step | Program | Detail |%s\n| --- | --- | --- | --- |%s\n", column, line)
	alerts := grouped(list)
	for i, a := range alerts {
		if i == maxRows {
			fmt.Fprintf(b, "\n%s not shown.\n", count(len(alerts)-maxRows, "more alert"))
			break
		}
		what := alertText[a.Name]
		if a.High {
			what = "**" + what + "**"
		}
		switch {
		case a.Blocked:
			what += " (blocked)"
		case r.Mode != policy.ModeEnforce && (a.Name == policy.AlertProgramNotAllowed || a.Name == policy.AlertKernelFeature):
			what += " (enforce mode would block it)"
		}
		fmt.Fprintf(b, "| %s%s | %s | %s | %s |", what, times(a.Count), r.stepNames(a.ReportOrigin), a.led(), names(a.details, 10))
		if expected {
			fmt.Fprintf(b, " %s |", text(a.Expected))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

// alertRow is a row in the table of alerts.
type alertRow struct {
	ReportAlert
	details []string
}

// led returns the alert's program, with the ones that led to it.
func (a *alertRow) led() string {
	s := where(a.ReportOrigin)
	if len(a.Chain) > 1 {
		s = strings.Replace(s, code(program(a.Program)), code(strings.Join(a.Chain, " › ")), 1)
	}
	return s
}

// grouped makes one row of the files that a program changed in a step, or tried
// to change, and one of the new programs that it started. It does the same for
// settings, hidden programs and those that aren't allowed.
func grouped(list []ReportAlert) (out []alertRow) {
	index := make(map[string]int)
	for _, a := range list {
		switch a.Name {
		case policy.AlertSourceChanged, policy.AlertActionChanged, policy.AlertNewProgram, policy.AlertRiskySetting, policy.AlertHiddenProgram,
			policy.AlertProgramNotAllowed, policy.AlertKernelFeature:
			k := strings.Join([]string{a.Name, strconv.FormatBool(a.Blocked), stepsKey(a.Steps), a.Container, a.Program, string(a.Source), a.Expected}, "\x00")
			if i, ok := index[k]; ok {
				if !slices.Contains(out[i].details, a.Detail) {
					out[i].details = append(out[i].details, a.Detail)
				}
				out[i].Count += a.Count
				out[i].Args = "" // they can come from several runs
				if !slices.Equal(out[i].Chain, a.Chain) {
					out[i].Chain = nil
				}
				continue
			}
			index[k] = len(out)
		}
		row := alertRow{ReportAlert: a}
		if a.Detail != "" {
			row.details = []string{a.Detail}
		}
		out = append(out, row)
	}
	return out
}

func (r *Report) policyText(b *strings.Builder) {
	p := r.Policy
	if p == nil {
		return
	}
	name := "the strict default"
	if p.Name != "" {
		name = code(p.Name)
		if p.Version != "" {
			name += " at version " + code(shortVersion(p.Version))
		}
	}
	if p.Local != "" {
		name += ", narrowed by this repository's own policy at version " + code(shortVersion(p.Local))
	}
	if p.Entry != "" {
		name += " with its entry " + code(p.Entry)
	}
	fmt.Fprintf(b, "Policy: %s, %s mode.", name, text(string(p.Mode)))
	if p.Reason != "" {
		b.WriteString(" " + text(p.Reason))
	}
	b.WriteString("\n\n")
	if p.Advisory != "" {
		fmt.Fprintf(b, "> [!WARNING]\n> %s\n\n", text(p.Advisory))
	}
	if len(p.NotApplied) > 0 {
		b.WriteString("Requested in this repository's own policy, but not applied:\n\n")
		for i, s := range p.NotApplied {
			if i == 30 {
				fmt.Fprintf(b, "- and %d more\n", len(p.NotApplied)-i)
				break
			}
			fmt.Fprintf(b, "- %s\n", code(s))
		}
		b.WriteString("\n")
	}
}

// refusal is a row in the table of what was blocked.
type refusal struct {
	ReportOrigin
	what, reason string // Markdown
	count        int
}

// blocked lists what the gateway refused, once for each program and place.
func (r *Report) blocked() []refusal {
	var out []refusal
	index := make(map[string]int)
	add := func(o ReportOrigin, what, reason string, n int) {
		o.Args = "" // the attempts can come from several runs
		k := strings.Join([]string{stepsKey(o.Steps), o.Container, o.Program, string(o.Source), what, reason}, "\x00")
		if i, ok := index[k]; ok {
			out[i].count += n
			return
		}
		index[k] = len(out)
		out = append(out, refusal{o, what, reason, n})
	}
	outside := func(blocklist bool) string {
		if blocklist {
			return "The central blocklist has this name."
		}
		return "The policy doesn't list this name."
	}
	for _, l := range r.Lookups {
		if l.Blocked {
			name, reason := l.Name, outside(r.Mode != policy.ModeEnforce)
			if name == "" {
				name, reason = "unreadable query", "Only names that can be checked are answered."
			}
			add(l.ReportOrigin, code(name), reason, l.Count)
		}
	}
	for _, q := range r.Requests {
		if !q.Blocked {
			continue
		}
		what := code(net.JoinHostPort(q.Address, strconv.Itoa(int(q.Port))))
		if q.Host != "" {
			what = code(q.Host)
		}
		if q.Method != "" {
			what += " " + code(q.Method+" "+q.Path)
		}
		add(q.ReportOrigin, what, text(sentence(q.Reason)), q.Count)
	}
	for _, c := range r.Connections {
		if c.Blocked && !(c.Protocol == "tcp" && proxied(c.Port)) {
			reason := "Only DNS and ports 80 and 443 are open."
			if c.Internal {
				reason = "The VM's own network is closed."
			}
			add(c.ReportOrigin, destination(c), reason, c.Count)
		}
	}
	slices.SortStableFunc(out, func(a, b refusal) int { return slices.Compare(a.Steps, b.Steps) })
	return out
}

func sentence(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

// blockedTables lists what was blocked, allowed requests that failed, and in
// monitor mode the connections that enforce mode would block.
func (r *Report) blockedTables(b *strings.Builder, blocked []refusal) {
	table := func(title, note, column string, rows []refusal) {
		if len(rows) == 0 {
			return
		}
		fmt.Fprintf(b, "### %s\n\n", title)
		if note != "" {
			b.WriteString(note + "\n\n")
		}
		fmt.Fprintf(b, "| Step | Program | %s | Reason |\n| --- | --- | --- | --- |\n", column)
		for i, row := range rows {
			if i == maxRows || b.Len() > maxSummary/3 {
				fmt.Fprintf(b, "\n%s not shown.\n", count(len(rows)-i, "more row"))
				break
			}
			fmt.Fprintf(b, "| %s | %s | %s%s | %s |\n", r.stepNames(row.ReportOrigin), where(row.ReportOrigin), row.what, times(row.count), row.reason)
		}
		b.WriteString("\n")
	}
	table("Blocked", "", "Destination", blocked)

	var failed []refusal
	for _, q := range r.Requests {
		if !q.Blocked && q.Reason != "" {
			failed = append(failed, refusal{q.ReportOrigin, code(q.Host), text(sentence(q.Reason)), q.Count})
		}
	}
	table("Allowed, but failed", "", "Host", failed)

	if r.Policy == nil || r.Mode == policy.ModeEnforce {
		return
	}
	var would []refusal
	for _, c := range r.Connections {
		if c.Blocked || !c.FromJob() || c.Internal || c.Port == 53 {
			continue
		}
		switch {
		case c.Protocol != "tcp" || !proxied(c.Port):
			would = append(would, refusal{c.ReportOrigin, destination(c), "Only DNS and ports 80 and 443 stay open.", c.Count})
		case len(c.Hosts) == 0:
			would = append(would, refusal{c.ReportOrigin, destination(c), "No name was looked up for this address.", c.Count})
		}
	}
	table("Connections that enforce mode would block", "", "Destination", would)
	would = nil
	for _, q := range r.Requests {
		if r.effective == nil || q.Blocked || q.Method == "" || !q.FromJob() || r.effective.Access(q.Host) != policy.Limited || r.effective.AllowsRequest(q.Host, q.Method, q.Path) {
			continue
		}
		would = append(would, refusal{q.ReportOrigin, code(q.Host) + " " + code(q.Method+" "+q.Path), "The policy doesn't allow this method and path.", q.Count})
	}
	table("Requests that enforce mode would block", "", "Request", would)
}

// reads reports whether the policy asks to read encrypted requests in monitor
// mode.
func (r *Report) reads() bool {
	return r.effective != nil && r.Mode != policy.ModeEnforce && r.effective.TLSVisibility != policy.VisibilityOff
}

// requestTables lists the requests that were read in monitor mode, and the
// connections where that wasn't possible.
func (r *Report) requestTables(b *strings.Builder) {
	if !r.reads() {
		return
	}
	type group struct {
		ReportOrigin
		host, method, unread string
		paths                []string
		count                int
	}
	var read, unread []*group
	index := make(map[string]*group)
	for _, q := range r.Requests {
		if q.Blocked || !q.FromJob() || (q.Method == "" && q.Unread == "") {
			continue
		}
		k := strings.Join([]string{stepsKey(q.Steps), q.Container, q.Program, string(q.Source), q.Host, q.Method, q.Unread}, "\x00")
		g := index[k]
		if g == nil {
			g = &group{ReportOrigin: q.ReportOrigin, host: q.Host, method: q.Method, unread: q.Unread}
			g.Args = "" // the requests can come from several runs
			index[k] = g
			if q.Method == "" {
				unread = append(unread, g)
			} else {
				read = append(read, g)
			}
		}
		g.count += q.Count
		if q.Path != "" && !slices.Contains(g.paths, q.Path) {
			g.paths = append(g.paths, q.Path)
		}
	}
	sends := func(g *group) int {
		switch g.method {
		case "GET", "HEAD", "OPTIONS":
			return 1
		}
		return 0
	}
	slices.SortStableFunc(read, func(a, b *group) int {
		return cmp.Or(cmp.Compare(sends(a), sends(b)), slices.Compare(a.Steps, b.Steps))
	})
	slices.SortStableFunc(unread, func(a, b *group) int { return slices.Compare(a.Steps, b.Steps) })

	b.WriteString("### Requests by step\n\n")
	if len(read) == 0 {
		b.WriteString("None could be read.\n\n")
	} else {
		b.WriteString("Those that can send data come first.\n\n| Step | Program | Host | Request |\n| --- | --- | --- | --- |\n")
		for i, g := range read {
			if i == maxRows || b.Len() > maxSummary*2/3 {
				fmt.Fprintf(b, "\n%s not shown.\n", count(len(read)-i, "more row"))
				break
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s %s%s |\n", r.stepNames(g.ReportOrigin), where(g.ReportOrigin), code(g.host), code(g.method), names(g.paths, 3), times(g.count))
		}
		b.WriteString("\n")
	}
	if len(unread) == 0 {
		return
	}
	fmt.Fprintf(b, "<details><summary>Connections that stayed encrypted (%d)</summary>\n\n| Step | Program | Host | Reason |\n| --- | --- | --- | --- |\n", len(unread))
	for i, g := range unread {
		if i == maxRows || b.Len() > maxSummary*3/4 {
			fmt.Fprintf(b, "\n%s not shown.\n", count(len(unread)-i, "more row"))
			break
		}
		fmt.Fprintf(b, "| %s | %s | %s%s | %s |\n", r.stepNames(g.ReportOrigin), where(g.ReportOrigin), code(cmp.Or(g.host, "unknown")), times(g.count), text(sentence(g.unread)))
	}
	b.WriteString("\n</details>\n\n")
}

// inside returns the names that led steps to the VM itself.
func (r *Report) inside() (out []string) {
	for _, l := range r.Lookups {
		if l.Inside && l.FromJob() && !slices.Contains(out, l.Name) {
			out = append(out, l.Name)
		}
	}
	return out
}

// lookupTables lists the names that need attention: those that the policy
// doesn't list, and those that were looked up without connecting. The other
// names are in the table of connections.
func (r *Report) lookupTables(b *strings.Builder) {
	type group struct {
		ReportOrigin
		names []string
	}
	table := func(title, note string, include func(ReportLookup) bool) {
		var groups []*group
		index := make(map[string]*group)
		for _, l := range r.Lookups {
			if !l.FromJob() || !include(l) {
				continue
			}
			k := strings.Join([]string{stepsKey(l.Steps), l.Container, l.Program, string(l.Source)}, "/")
			if index[k] == nil {
				index[k] = &group{ReportOrigin: l.ReportOrigin}
				index[k].Args = "" // the names can come from several runs
				groups = append(groups, index[k])
			}
			name := l.Name
			if name == "" {
				name = "unreadable query"
			}
			if !slices.Contains(index[k].names, name) {
				index[k].names = append(index[k].names, name)
			}
		}
		if len(groups) == 0 {
			return
		}
		slices.SortStableFunc(groups, func(a, b *group) int { return slices.Compare(a.Steps, b.Steps) })
		fmt.Fprintf(b, "### %s\n\n%s\n\n| Step | Program | Names |\n| --- | --- | --- |\n", title, note)
		for i, g := range groups {
			if i == maxRows || b.Len() > maxSummary*3/4 {
				fmt.Fprintf(b, "\n%s not shown.\n", count(len(groups)-i, "more row"))
				break
			}
			fmt.Fprintf(b, "| %s | %s | %s |\n", r.stepNames(g.ReportOrigin), where(g.ReportOrigin), names(g.names, 30))
		}
		b.WriteString("\n")
	}

	table("Names outside the policy", "The policy doesn't list these names. Enforce mode would block them.", func(l ReportLookup) bool {
		return r.Mode != policy.ModeEnforce && !l.Blocked && l.Allowed != nil && !*l.Allowed
	})
	connected := make(map[string]bool)
	for _, c := range r.Connections {
		for _, h := range c.Hosts {
			connected[h] = true
		}
	}
	table("Names looked up without a connection", "A lookup can carry data by itself, so check any that look unusual.", func(l ReportLookup) bool {
		return !l.Blocked && !connected[l.Name]
	})
}

// programTable lists the programs that each step started, itself or in the
// containers of an image.
func (r *Report) programTable(b *strings.Builder) {
	type group struct {
		ReportOrigin
		names  []string
		counts map[string]int
	}
	var groups []*group
	index := make(map[string]*group)
	for i := range r.Programs {
		p := &r.Programs[i]
		k := strings.Join([]string{stepsKey(p.Steps), cmp.Or(p.Image, p.Container), string(p.Source)}, "\x00")
		g := index[k]
		if g == nil {
			g = &group{ReportOrigin: p.ReportOrigin, counts: make(map[string]int)}
			index[k] = g
			groups = append(groups, g)
		}
		if g.counts[p.Program] == 0 {
			g.names = append(g.names, p.Program)
		}
		g.counts[p.Program] += p.Count
	}
	if len(groups) == 0 {
		return
	}
	slices.SortStableFunc(groups, func(a, b *group) int { return slices.Compare(a.Steps, b.Steps) })
	b.WriteString("<details><summary>Programs by step</summary>\n\n| Step | Programs |\n| --- | --- |\n")
	for i, g := range groups {
		if i == maxRows || b.Len() > maxSummary*7/8 {
			fmt.Fprintf(b, "\n%s not shown.\n", count(len(groups)-i, "more row"))
			break
		}
		// Those that the VM's image brought are the least interesting.
		slices.SortStableFunc(g.names, func(a, b string) int { return cmp.Compare(brought(a), brought(b)) })
		var list []string
		for j, n := range g.names {
			if j == maxListed {
				list = append(list, fmt.Sprintf("and %d more", len(g.names)-maxListed))
				break
			}
			list = append(list, code(n)+times(g.counts[n]))
		}
		fmt.Fprintf(b, "| %s%s | %s |\n", r.stepNames(g.ReportOrigin), inside(g.ReportOrigin), strings.Join(list, ", "))
	}
	b.WriteString("\n</details>\n\n")
}

// brought returns 1 for programs in the system's own folders.
func brought(file string) int {
	for _, dir := range []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/bin/", "/sbin/"} {
		if strings.HasPrefix(file, dir) {
			return 1
		}
	}
	return 0
}

func names(list []string, limit int) string {
	var out []string
	for i, n := range list {
		if i == limit {
			out = append(out, fmt.Sprintf("and %d more", len(list)-limit))
			break
		}
		out = append(out, code(n))
	}
	return strings.Join(out, ", ")
}

// shortVersion cuts a commit ID to its usual length.
func shortVersion(s string) string {
	s = strings.TrimPrefix(s, "sha256:")
	return s[:min(len(s), 12)]
}

func (r *Report) stepNames(o ReportOrigin) string {
	// Without a program, nothing says what caused it.
	if o.Source == SourceSystem && o.Program != "" {
		return "VM service"
	}
	if len(o.Steps) == 0 {
		return "Unknown"
	}
	names := make([]string, 0, len(o.Steps))
	for _, i := range o.Steps {
		if i < len(r.Steps) {
			names = append(names, text(r.Steps[i].Name))
		}
	}
	s := strings.Join(names, " or ")
	if o.Method == MethodTime {
		s += " (likely)"
	}
	return s
}

func where(o ReportOrigin) string {
	s := code(program(o.Program))
	if o.Args != "" {
		s += "<br><sub>" + text(o.Args) + "</sub>"
	}
	return s + inside(o)
}

// inside says so if it happened outside the step's own processes.
func inside(o ReportOrigin) string {
	switch {
	case o.Source == SourceContainer && o.Image != "":
		return "<br>in container " + code(o.Image)
	case o.Source == SourceContainer:
		return "<br>in a container"
	case o.Source == SourceDocker:
		return "<br>through Docker"
	}
	return ""
}

func destination(c ReportConnection) string {
	d := c.Address
	if c.Port != 0 {
		d = net.JoinHostPort(c.Address, strconv.Itoa(int(c.Port)))
	}
	s := code(d)
	if len(c.Hosts) > 0 {
		s = names(c.Hosts, 3) + " " + s
	}
	if c.Protocol != "tcp" {
		s += " " + text(strings.ToUpper(c.Protocol))
	}
	if c.Internal {
		s += " (internal)"
	}
	return s
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func times(n int) string {
	if n == 1 {
		return ""
	}
	return fmt.Sprintf(" ×%d", n)
}

// text escapes a value for a Markdown table cell. Punctuation becomes HTML
// entities, so it can't start a link, an image, HTML, a mention or a new cell.
func text(s string) string {
	const limit = 300
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n++; n > limit {
			b.WriteString("…")
			break
		}
		switch {
		case r == ' ' || unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case !unicode.IsPrint(r):
		default:
			fmt.Fprintf(&b, "&#%d;", r)
		}
	}
	return b.String()
}

func code(s string) string {
	if s == "" {
		return ""
	}
	// Entities are still needed inside <code>, because GitHub parses Markdown
	// there.
	return "<code>" + text(s) + "</code>"
}
