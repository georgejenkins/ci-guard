package policy

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// Line is one part of an effective policy and where it came from.
type Line struct{ What, Value, From string }

// Layers are the policies that an effective policy was made from.
type Layers struct {
	// Central is nil if the strict default applies. Local is nil if the
	// repository has no policy.
	Central, Local         *Policy
	CentralName, LocalName string
	// Base is the central policy with every field decided, and Merged what
	// is left of it after Local.
	Base, Merged Effective
}

const (
	fromDefault = "strict default"
	fromLimits  = "limits for GitHub's own hosts"
	fromRunner  = "needed by GitHub's runner"
)

// Explain lists an effective policy: first its settings, then its programs and
// its hosts. There are no programs if every one may run.
func (l *Layers) Explain() (settings, programs, hosts []Line) {
	c, b, m := l.Central, &l.Base, &l.Merged
	if c == nil {
		c = new(Policy)
	}
	var sudo *bool
	var docker *DockerAccess
	var namespaces, rare *bool
	if p := c.Privileges; p != nil {
		sudo, docker, namespaces, rare = p.Sudo, p.Docker, p.UserNamespaces, p.RareKernelFeatures
	}
	add := func(what string, base, merged any, set bool) {
		from := fromDefault
		if set {
			from = l.CentralName
		}
		if !reflect.DeepEqual(base, merged) {
			from = fmt.Sprintf("%s (%s says %s)", l.LocalName, from, text(base))
		}
		settings = append(settings, Line{what, text(merged), from})
	}
	add("mode", b.Mode, m.Mode, c.Mode != nil)
	add("sudo", b.Sudo, m.Sudo, sudo != nil)
	add("docker", b.Docker, m.Docker, docker != nil)
	add("user_namespaces", !b.NoUserNamespaces, !m.NoUserNamespaces, namespaces != nil)
	add("rare_kernel_features", !b.NoRareFeatures, !m.NoRareFeatures, rare != nil)
	add("build_proxy", b.BuildProxy, m.BuildProxy, c.BuildProxy != nil)
	add("tetragon", b.Tetragon, m.Tetragon, c.Tetragon != nil)
	add("kill_on", b.KillOn, m.KillOn, c.KillOn != nil)
	add("tls_visibility", b.TLSVisibility, m.TLSVisibility, c.TLSVisibility != nil)

	base, merged := &names{b.DNS, b.HTTPS}, &names{m.DNS, m.HTTPS}
	listed := new(names)
	if l.Central != nil {
		listed = &names{Resolve(l.Central).DNS, Resolve(l.Central).HTTPS}
	}
	done := make(map[string]bool)
	for _, host := range merged.patterns() {
		if done[host] || coversAny(runnerHosts, host) {
			continue
		}
		done[host] = true
		rules, _ := merged.at(host)
		was, _ := base.at(host)
		from := l.CentralName
		if _, ok := listed.at(host); !ok || (slices.Contains(limitedHosts, host) && !coversAny(httpsHosts(listed.https), host)) {
			from = fromLimits
		}
		if !slices.Contains(base.patterns(), host) || !reflect.DeepEqual(rules, was) {
			from += ", narrowed by " + l.LocalName
		}
		value := "any request"
		if rules != nil {
			var each []string
			for _, r := range rules {
				each = append(each, describe(r))
			}
			value = strings.Join(each, "; ")
		}
		if m.Blocks(host) {
			value, from = "nothing", "the central blocklist"
		}
		hosts = append(hosts, Line{host, value, from})
	}
	for _, host := range slices.Concat(runnerHosts, runnerServices) {
		hosts = append(hosts, Line{host, "any request", fromRunner})
	}
	return settings, l.programs(), hosts
}

func (l *Layers) programs() (lines []Line) {
	b, m := l.Base.Programs, l.Merged.Programs
	if m == nil {
		return nil
	}
	if b == nil {
		b = new(Programs)
	}
	if m.Allow == nil {
		lines = append(lines, Line{"every program", "allowed", fromDefault})
	} else {
		for _, p := range *m.Allow {
			from := l.CentralName
			if b.Allow == nil {
				from = l.LocalName
			} else if !slices.Contains(*b.Allow, p) {
				from += ", narrowed by " + l.LocalName
			}
			lines = append(lines, Line{p, "allowed", from})
		}
		lines = append(lines, Line{"the runner's own programs", "allowed", fromRunner})
	}
	for _, p := range m.Deny {
		from := l.CentralName
		if !slices.Contains(b.Deny, p) {
			from = l.LocalName
		}
		lines = append(lines, Line{p, "denied", from})
	}
	return lines
}

// Alerts lists what a policy adds to the files with credentials and to the risky
// settings, and the alerts that it expects.
func (l *Layers) Alerts() (credentials, risky, expected []Line) {
	from := func(central, local bool) string {
		switch {
		case local:
			return l.LocalName
		case central:
			return l.CentralName
		}
		return SettingsFile
	}
	c, own := l.Central, new(RiskySettings)
	if c == nil {
		c = new(Policy)
	}
	if c.RiskySettings != nil {
		own = c.RiskySettings
	}
	known := builtIn()
	for _, x := range l.Merged.Credentials {
		central := c.Credentials != nil && slices.ContainsFunc(*c.Credentials, func(o Credential) bool { return reflect.DeepEqual(o, x) })
		credentials = append(credentials, Line{x.File, text(x.Programs), from(central, x.Local)})
	}
	credentials = append(credentials, Line{fmt.Sprintf("%d common files", len(known.Credentials)), "the tools that need them", "built in"})
	for _, x := range l.Merged.RiskySettings.Variables {
		central := slices.ContainsFunc(own.Variables, func(o RiskyVariable) bool { return reflect.DeepEqual(o, x) })
		risky = append(risky, Line{x.Name, x.describe(), from(central, x.Local)})
	}
	for _, x := range l.Merged.RiskySettings.Programs {
		central := slices.Contains(own.Programs, x)
		local := !central && l.Local != nil && l.Local.RiskySettings != nil && slices.Contains(l.Local.RiskySettings.Programs, x)
		risky = append(risky, Line{x, "in a folder of PATH", from(central, local)})
	}
	risky = append(risky, Line{fmt.Sprintf("%d common variables", len(known.RiskySettings.Variables)), "with a risky value", "built in"},
		Line{fmt.Sprintf("%d common programs", len(known.RiskySettings.Programs)), "in a folder of PATH", "built in"})
	for _, x := range l.Merged.ExpectedAlerts {
		central := c.ExpectedAlerts != nil && slices.Contains(*c.ExpectedAlerts, x)
		expected = append(expected, Line{x.describe(), x.Reason, from(central, false)})
	}
	return credentials, risky, expected
}

func (x *ExpectedAlert) describe() string {
	s := x.Alert
	if x.Program != "" {
		s += " by " + x.Program
	}
	if x.Detail != "" {
		s += " about " + x.Detail
	}
	return s
}

func httpsHosts(rules []HTTPSRule) (out []string) {
	for _, r := range rules {
		out = append(out, r.Host)
	}
	return out
}

func describe(r HTTPSRule) string {
	methods, paths := "any method", "any path"
	if r.Methods != nil {
		if len(*r.Methods) == 0 {
			return "nothing"
		}
		methods = strings.Join(*r.Methods, ", ")
	}
	if r.Paths != nil {
		if len(*r.Paths) == 0 {
			return "nothing"
		}
		paths = strings.Join(*r.Paths, ", ")
	}
	return methods + " on " + paths
}

func text(v any) string {
	switch v := v.(type) {
	case []string:
		if len(v) == 0 {
			return "none"
		}
		return strings.Join(v, ", ")
	case bool:
		if !v {
			return "off"
		}
		return "on"
	}
	return fmt.Sprint(v)
}
