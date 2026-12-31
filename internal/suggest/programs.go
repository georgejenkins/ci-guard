package suggest

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

const (
	work  = policy.Home + "/work/"
	cache = "/opt/hostedtoolcache/"
)

// alwaysRuns reports whether a program is the runner's or ci-guard's own.
func alwaysRuns(file string) bool {
	return monitor.IsRunnersNode(file) || strings.HasPrefix(file, policy.Home+"/actions-runner/") || strings.HasPrefix(file, "/usr/lib/ci-guard/")
}

// programPattern turns the path of a program in the record, which has * for
// versions and random names, into one for a policy, or into nothing
// if it can't be listed.
//
// Steps can put any file into some folders, so a program's name says little
// there. Those get a wildcard for the whole folder.
func programPattern(file string) string {
	if !strings.HasPrefix(file, "/") || strings.HasSuffix(file, " (deleted)") {
		return ""
	}
	for _, open := range []string{work, policy.Home + "/", cache} {
		if rest, ok := strings.CutPrefix(file, open); ok {
			if name, _, below := strings.Cut(rest, "/"); below && name != "_temp" {
				file = open + name + "/*"
			}
			break
		}
	}
	if start, _, ok := strings.Cut(file, "*"); ok {
		if strings.Count(start, "/") < 2 {
			return "" // it would cover almost everything
		}
		file = start + "*"
	}
	if rest, ok := strings.CutPrefix(file, policy.Home+"/"); ok {
		file = "~/" + rest
	}
	if p, _ := policy.Parse([]byte("version: 1\nprograms: {allow: ["+strconv.Quote(file)+"]}\n"), policy.Local); p == nil {
		return ""
	}
	return file
}

// programs writes a list of the programs that steps started.
func programs(jobs []Job, runs int) string {
	found, left := make(places), make(places)
	for _, j := range jobs {
		steps := stepNames(j)
		for _, e := range j.Events {
			// An image brings its own programs, which the list isn't about.
			p := e.Program
			if p == nil || p.Source != monitor.SourceStep || alwaysRuns(p.Program) {
				continue
			}
			var at *place
			if pattern := programPattern(p.Program); pattern != "" {
				at = found.get(pattern)
			} else {
				at = left.get(p.Program)
			}
			at.used = true
			at.runs[j.Run] = true
			for _, s := range p.Steps {
				add(&at.steps, steps[s])
			}
		}
	}
	var b strings.Builder
	if len(found) == 0 {
		b.WriteString("\n# No programs were recorded, so there is no list of them.\n")
		return b.String()
	}
	b.WriteString("# These programs were started, by their real paths. Where steps can put files of\n# their own, the whole folder is listed.\nprograms:\n  allow:\n")
	var names []string
	for name := range found {
		names = append(names, name)
	}
	for _, name := range covered(names) {
		fmt.Fprintf(&b, "    - %s # %s\n", strconv.Quote(name), found[name].note(runs))
	}
	b.WriteString("# In a user namespace, a step can put any program at one of these paths. If a step\n# needs one, there is an alert.\nprivileges: { user_namespaces: false }\n")
	if len(left) > 0 {
		b.WriteString("# Not listed, because these have no path that can be listed:\n")
		for _, p := range left.sorted() {
			fmt.Fprintf(&b, "#   %s: %s\n", comment(p.name), p.note(runs))
		}
	}
	return b.String()
}

func stepNames(j Job) map[int]string {
	steps := make(map[int]string)
	for _, e := range j.Events {
		if e.Step != nil {
			steps[e.Step.Index] = e.Step.Name
		}
	}
	return steps
}
