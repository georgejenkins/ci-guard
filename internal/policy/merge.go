package policy

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
)

var dockerOrder = []DockerAccess{DockerNone, DockerBuild, DockerRestricted, DockerFull}

// Merge tightens a central policy with a repository's own, from which ForJob has
// taken what is for the job. The result never allows anything that central
// doesn't. notApplied lists what the local file asks for but doesn't get.
func Merge(central Effective, local *Policy) (merged Effective, notApplied []string) {
	merged = central
	if local == nil {
		return merged, nil
	}
	refuse := func(format string, args ...any) { notApplied = append(notApplied, fmt.Sprintf(format, args...)) }

	if local.Mode != nil {
		if *local.Mode == ModeEnforce {
			merged.Mode = ModeEnforce
		} else if central.Mode == ModeEnforce {
			refuse("mode: monitor, because the platform team's policy uses enforce")
		}
	}
	merged.Tetragon = union(central.Tetragon, local.Tetragon)
	merged.KillOn = union(central.KillOn, local.KillOn)
	var programs, paths []string
	merged.Credentials, programs = mergeCredentials(central.Credentials, local.Credentials)
	merged.RiskySettings, paths = mergeRisky(&central.RiskySettings, local.RiskySettings)
	notApplied = slices.Concat(notApplied, programs, paths)
	if local.ExpectedAlerts != nil {
		for _, x := range *local.ExpectedAlerts {
			refuse("expected_alerts: %s, because only the platform team can expect alerts", x.describe())
		}
	}
	if local.BuildProxy != nil {
		merged.BuildProxy = central.BuildProxy && *local.BuildProxy
		if *local.BuildProxy && !central.BuildProxy {
			refuse("build_proxy: true, because the platform team's policy doesn't turn it on")
		}
	}
	if v := local.TLSVisibility; v != nil {
		// Reading more requests doesn't allow any.
		merged.TLSVisibility = max(central.TLSVisibility, *v)
		if *v < central.TLSVisibility {
			refuse("tls_visibility: %s, because the platform team's policy says %s", v.yaml(), central.TLSVisibility.yaml())
		}
	}
	if p := local.Privileges; p != nil {
		if p.Sudo != nil {
			merged.Sudo = central.Sudo && *p.Sudo
			if *p.Sudo && !central.Sudo {
				refuse("privileges: sudo: true, because the platform team's policy doesn't allow it")
			}
		}
		if p.Docker != nil {
			if slices.Index(dockerOrder, *p.Docker) < slices.Index(dockerOrder, central.Docker) {
				merged.Docker = *p.Docker
			} else if *p.Docker != central.Docker {
				refuse("privileges: docker: %s, because the platform team's policy allows only %s", *p.Docker, central.Docker)
			}
		}
		off := func(name string, local *bool, central bool) bool {
			if local != nil && *local && central {
				refuse("privileges: %s: true, because the platform team's policy doesn't allow it", name)
			}
			return central || isOff(local)
		}
		merged.NoUserNamespaces = off("user_namespaces", p.UserNamespaces, central.NoUserNamespaces)
		merged.NoRareFeatures = off("rare_kernel_features", p.RareKernelFeatures, central.NoRareFeatures)
	}
	if local.Programs != nil {
		merged.Programs = mergePrograms(central.Programs, local.Programs)
		notApplied = append(notApplied, refusedPrograms(central.Programs, local.Programs)...)
	}
	if local.DNS != nil || local.HTTPS != nil {
		both := intersect(&names{central.DNS, central.HTTPS}, localNames(central, local))
		merged.DNS, merged.HTTPS = both.dns, both.https
		notApplied = append(notApplied, refusedNames(&central, &merged, local)...)
	}
	return merged, notApplied
}

func mergePrograms(central, local *Programs) *Programs {
	if central == nil {
		central = new(Programs)
	}
	return &Programs{Allow: intersectLists(central.Allow, local.Allow, pathCovers), Deny: union(central.Deny, &local.Deny)}
}

// refusedPrograms lists the programs that a local file allows but central
// doesn't.
func refusedPrograms(central, local *Programs) (out []string) {
	if central == nil || central.Allow == nil || local.Allow == nil {
		return nil
	}
	for _, p := range *local.Allow {
		some := *intersectLists(central.Allow, &[]string{p}, pathCovers)
		switch {
		case len(some) == 0:
			out = append(out, fmt.Sprintf("programs: allow: %s, because the platform team's policy doesn't allow it", p))
		case !slices.Contains(some, p):
			out = append(out, fmt.Sprintf("programs: allow: %s, except %s, because the platform team's policy doesn't allow the rest", p, strings.Join(some, ", ")))
		}
	}
	return out
}

func union(a []string, b *[]string) []string {
	out := append([]string{}, a...)
	if b != nil {
		for _, s := range *b {
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}

// localNames writes out what a local file leaves unsaid. A field left out
// changes nothing, so it allows whatever central has in that field. The hosts
// that the runner needs can be limited but not removed.
func localNames(central Effective, local *Policy) *names {
	n := new(names)
	setList(&n.dns, local.DNS)
	setList(&n.https, local.HTTPS)
	if local.DNS == nil {
		n.dns = append(n.dns, central.DNS...)
	}
	if local.HTTPS == nil {
		for _, r := range central.HTTPS {
			n.dns = append(n.dns, r.Host)
		}
	}
	n.dns = append(n.dns, RequiredHosts...)
	return n
}

// intersect returns what both a and b allow. Any two patterns are disjoint or
// one covers the other, so each result is one of the two.
func intersect(a, b *names) *names {
	out := &names{dns: []string{}, https: []HTTPSRule{}}
	done := make(map[string]bool)
	add := func(x, y string) {
		host, ok := narrower(x, y, hostCovers)
		if !ok || done[host] {
			return
		}
		done[host] = true
		// Both cover host, because each has an entry that does.
		ra, _ := a.at(host)
		rb, _ := b.at(host)
		switch {
		case ra == nil && rb == nil:
			out.dns = append(out.dns, host)
		case ra == nil:
			out.https = append(out.https, withHost(rb, host)...)
		case rb == nil:
			out.https = append(out.https, withHost(ra, host)...)
		default:
			out.https = append(out.https, intersectRules(ra, rb, host)...)
		}
	}
	for _, x := range a.patterns() {
		for _, y := range b.patterns() {
			add(x, y)
		}
	}
	// Leave out names that another entry covers anyway.
	out.dns = slices.DeleteFunc(out.dns, func(d string) bool {
		return slices.ContainsFunc(out.dns, func(o string) bool { return o != d && hostCovers(o, d) })
	})
	return out
}

func (n *names) patterns() []string {
	out := slices.Clone(n.dns)
	for _, r := range n.https {
		out = append(out, r.Host)
	}
	return out
}

// narrower returns the pattern that the other one covers, if either does.
func narrower(a, b string, covers func(a, b string) bool) (string, bool) {
	switch {
	case covers(a, b):
		return b, true
	case covers(b, a):
		return a, true
	}
	return "", false
}

func withHost(rules []HTTPSRule, host string) []HTTPSRule {
	rules = slices.Clone(rules)
	for i := range rules {
		rules[i].Host = host
	}
	return rules
}

func intersectRules(a, b []HTTPSRule, host string) []HTTPSRule {
	var out []HTTPSRule
	for _, x := range a {
		for _, y := range b {
			r := HTTPSRule{
				Host:    host,
				Methods: intersectLists(x.Methods, y.Methods, func(a, b string) bool { return a == b }),
				Paths:   intersectLists(x.Paths, y.Paths, pathCovers),
			}
			empty := (r.Methods != nil && len(*r.Methods) == 0) || (r.Paths != nil && len(*r.Paths) == 0)
			if !empty && !slices.ContainsFunc(out, func(o HTTPSRule) bool { return reflect.DeepEqual(o, r) }) {
				out = append(out, r)
			}
		}
	}
	if len(out) == 0 {
		// Keep the host, or a wider entry would apply to it instead.
		return []HTTPSRule{{Host: host, Methods: &[]string{}}}
	}
	return out
}

// intersectLists treats nil as everything.
func intersectLists(a, b *[]string, covers func(a, b string) bool) *[]string {
	if a == nil {
		return b
	} else if b == nil {
		return a
	}
	out := []string{}
	for _, x := range *a {
		for _, y := range *b {
			if n, ok := narrower(x, y, covers); ok && !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return &out
}

// refusedNames lists the hosts, methods and paths in a local file that the
// merged policy doesn't have.
func refusedNames(central, merged *Effective, local *Policy) (out []string) {
	have := &names{append(slices.Clone(central.DNS), RequiredHosts...), central.HTTPS}
	refused := func(field, host string) bool {
		if _, ok := have.at(host); ok {
			return false
		}
		var some []string
		for _, h := range have.patterns() {
			if hostCovers(host, h) && !slices.Contains(some, h) {
				some = append(some, h)
			}
		}
		if len(some) > 0 {
			out = append(out, fmt.Sprintf("%s: %s, except %s, because the platform team's policy doesn't allow the rest", field, host, strings.Join(some, ", ")))
		} else {
			out = append(out, fmt.Sprintf("%s: %s, because the platform team's policy doesn't allow it", field, host))
		}
		return true
	}
	if local.DNS != nil {
		for _, h := range *local.DNS {
			refused("dns", h)
		}
	}
	if local.HTTPS == nil {
		return out
	}
	for _, r := range *local.HTTPS {
		if refused("https", r.Host) || coversAny(runnerHosts, r.Host) {
			continue
		}
		rules, _ := (&names{merged.DNS, merged.HTTPS}).at(r.Host)
		missing := func(field string, want *[]string, got func(HTTPSRule) *[]string, covers func(a, b string) bool) {
			if want == nil {
				return
			}
			for _, w := range *want {
				if !slices.ContainsFunc(rules, func(m HTTPSRule) bool {
					return got(m) == nil || slices.ContainsFunc(*got(m), func(g string) bool { return covers(g, w) })
				}) {
					out = append(out, fmt.Sprintf("https: %s: %s: %s, because the platform team's policy doesn't allow it", r.Host, field, w))
				}
			}
		}
		missing("methods", r.Methods, func(m HTTPSRule) *[]string { return m.Methods }, func(a, b string) bool { return a == b })
		missing("paths", r.Paths, func(m HTTPSRule) *[]string { return m.Paths }, pathCovers)
	}
	return out
}
