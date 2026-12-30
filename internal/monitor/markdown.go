package monitor

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/georgejenkins/musical-spork/internal/policy"
)

// maxSummary keeps the summary under GitHub's limit of 1 MiB per step.
const maxSummary = 900 << 10

const maxRows = 200

var alertText = map[string]string{
	policy.AlertRunnerMemory:  "Accessed the memory of the GitHub runner, which holds the job's secrets",
	policy.AlertProcessMemory: "Accessed another process's memory",
	policy.AlertEBPF:          "Loaded an eBPF program into the kernel",
	policy.AlertKernelModule:  "Loaded a kernel module",
	policy.AlertCredentials:   "Opened a credential file",
	policy.AlertRawSocket:     "Opened a raw network socket",
}

// Markdown writes the job summary. Everything that comes from the job is
// escaped, because a step chooses its own names, paths and arguments.
func (r *Report) Markdown() string {
	var b strings.Builder
	b.WriteString("## ci-guard: network activity\n\n")
	b.WriteString("Monitor only: nothing was blocked.")
	external := 0
	for _, c := range r.Connections {
		if !c.Internal && (c.Source == SourceStep || c.Source == SourceContainer || c.Source == SourceDocker) {
			external++
		}
	}
	fmt.Fprintf(&b, " Steps reached %s on the internet and raised %s.\n\n", count(external, "destination"), count(len(r.Alerts), "alert"))

	if len(r.Gaps) > 0 {
		b.WriteString("> [!WARNING]\n> **This report is incomplete.**\n")
		for _, g := range r.Gaps {
			fmt.Fprintf(&b, "> - %s\n", text(g))
		}
		b.WriteString("\n")
	}

	if len(r.Alerts) > 0 {
		b.WriteString("### Alerts\n\n| Alert | Step | Program | Detail |\n| --- | --- | --- | --- |\n")
		for i, a := range r.Alerts {
			if i == maxRows {
				fmt.Fprintf(&b, "\n%s not shown.\n", count(len(r.Alerts)-maxRows, "more alert"))
				break
			}
			what := alertText[a.Name]
			if a.High {
				what = "**" + what + "**"
			}
			fmt.Fprintf(&b, "| %s%s | %s | %s | %s |\n", what, times(a.Count), r.stepNames(a.ReportOrigin), where(a.ReportOrigin), code(a.Detail))
		}
		b.WriteString("\n")
	}

	var jobs, rest []ReportConnection
	for _, c := range r.Connections {
		if c.Source == SourceStep || c.Source == SourceContainer || c.Source == SourceDocker {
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
	b.WriteString("- Hostnames are not recorded yet, only addresses.\n")
	b.WriteString("- A step marked “likely” was matched by time, not by its processes.\n")
	b.WriteString("- Any step that can use `sudo` or Docker could switch monitoring off, so treat this as visibility, not protection.\n\n</details>\n")

	if b.Len() > maxSummary {
		return "## ci-guard: network activity\n\nThe report is too large to show here.\n"
	}
	return b.String()
}

func (r *Report) stepNames(o ReportOrigin) string {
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
	switch o.Source {
	case SourceContainer:
		if o.Image != "" {
			s += "<br>in container " + code(o.Image)
		} else {
			s += "<br>in a container"
		}
	case SourceDocker:
		s += "<br>through Docker"
	}
	return s
}

func destination(c ReportConnection) string {
	d := c.Address
	if c.Port != 0 {
		d = net.JoinHostPort(c.Address, strconv.Itoa(int(c.Port)))
	}
	s := code(d)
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
