package policy

import (
	"cmp"
	"slices"
	"strings"
)

// Effective is the policy that applies to a job, with every field decided.
type Effective struct {
	Mode Mode     `json:"mode"`
	DNS  []string `json:"dns"`
	// HTTPS can list a host several times. A request is then allowed if any of
	// those entries allows it.
	HTTPS      []HTTPSRule  `json:"https"`
	Tetragon   []string     `json:"tetragon"`
	Programs   *Programs    `json:"programs,omitempty"` // nil if every one may run
	Sudo       bool         `json:"sudo"`
	Docker     DockerAccess `json:"docker"`
	BuildProxy bool         `json:"build_proxy"`
	// NoUserNamespaces and NoRareFeatures turn off what Privileges describes.
	NoUserNamespaces bool          `json:"no_user_namespaces,omitempty"`
	NoRareFeatures   bool          `json:"no_rare_kernel_features,omitempty"`
	KillOn           []string      `json:"kill_on"`
	TLSVisibility    TLSVisibility `json:"tls_visibility"`
	// Credentials are more files to watch, beside those that ci-guard knows.
	Credentials []Credential `json:"credentials,omitempty"`
	// RiskySettings are more of them, in the same way.
	RiskySettings  RiskySettings   `json:"risky_settings,omitzero"`
	ExpectedAlerts []ExpectedAlert `json:"expected_alerts,omitempty"`
	// Blocklist is the platform team's list of hosts that no job may reach,
	// whatever its policy or mode.
	Blocklist []string `json:"blocklist,omitempty"`
	// RunnerHosts are more names that the GitHub runner needs, which GitHub
	// publishes and changes. They are its storage accounts.
	RunnerHosts []string `json:"runner_hosts,omitempty"`
}

// StrictDefault applies to a job that no central policy matches. It allows
// only the hosts that the GitHub runner itself needs.
func StrictDefault() Effective {
	return Effective{
		Mode:     ModeEnforce,
		DNS:      []string{},
		HTTPS:    []HTTPSRule{},
		Tetragon: []string{EgressPolicy, SecretsPolicy, HiddenPolicy, ActionsPolicy},
		Docker:   DockerBuild,
		KillOn:   []string{},
	}
}

// Resolve returns what a central policy means on its own. A field left out has
// the strict default's value.
func Resolve(p *Policy) Effective {
	e := StrictDefault()
	set(&e.Mode, p.Mode)
	setList(&e.DNS, p.DNS)
	setList(&e.HTTPS, p.HTTPS)
	setList(&e.Tetragon, p.Tetragon)
	setList(&e.KillOn, p.KillOn)
	setList(&e.Credentials, p.Credentials)
	setList(&e.ExpectedAlerts, p.ExpectedAlerts)
	if p.RiskySettings != nil {
		e.RiskySettings = *p.RiskySettings
	}
	set(&e.BuildProxy, p.BuildProxy)
	set(&e.TLSVisibility, p.TLSVisibility)
	if p.Privileges != nil {
		set(&e.Sudo, p.Privileges.Sudo)
		set(&e.Docker, p.Privileges.Docker)
		e.NoUserNamespaces = isOff(p.Privileges.UserNamespaces)
		e.NoRareFeatures = isOff(p.Privileges.RareKernelFeatures)
	}
	if p.Programs != nil {
		e.Programs = &Programs{Allow: p.Programs.Allow, Deny: slices.Clone(p.Programs.Deny)}
	}
	return e
}

func isOff(b *bool) bool { return b != nil && !*b }

// Restricts reports whether a policy has rules for programs or parts of the
// kernel. The first release of the agent doesn't know them.
func (e *Effective) Restricts() bool {
	return e.Programs != nil || e.NoUserNamespaces || e.NoRareFeatures
}

func set[T any](dst *T, v *T) {
	if v != nil {
		*dst = *v
	}
}

func setList[T any](dst *[]T, v *[]T) {
	if v != nil {
		*dst = append([]T{}, *v...)
	}
}

// RequiredHosts are the names that GitHub documents as needed to run jobs,
// download actions, upload logs and update the runner. Every policy allows
// them. GitHub also needs its own storage accounts under blob.core.windows.net,
// but anyone can create a name there, so the domain itself isn't listed.
var RequiredHosts = []string{
	"github.com",
	"api.github.com",
	"codeload.github.com",
	"*.actions.githubusercontent.com",
	"objects.githubusercontent.com",
	"objects-origin.githubusercontent.com",
	"github-releases.githubusercontent.com",
	"github-registry-files.githubusercontent.com",
	"release-assets.githubusercontent.com",
}

// limitedHosts are the required hosts where anyone with an account can store
// data. A policy that doesn't list them allows reading, and writing only to the
// job's own repository.
var limitedHosts = []string{"github.com", "api.github.com"}

// runnerHosts are the other required hosts. The runner itself talks to them, so
// a policy can't limit them and they are never decrypted.
var runnerHosts = slices.DeleteFunc(slices.Clone(RequiredHosts), func(h string) bool {
	return slices.Contains(limitedHosts, h)
})

// runnerServices are the names of the services that GitHub's hosted runners
// report to, and of the load balancers behind them. GitHub doesn't document
// them. In each, * stands for a part of the first label. The rest of
// githubapp.com isn't needed.
var runnerServices = []string{"hosted-compute-*.githubapp.com", "glb-*-public-internal.githubapp.com"}

func isRunnerService(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return slices.ContainsFunc(runnerServices, func(p string) bool {
		before, after, _ := strings.Cut(p, "*")
		return len(host) > len(before)+len(after) && strings.HasPrefix(host, before) && strings.HasSuffix(host, after) &&
			strings.Count(host, ".") == strings.Count(p, ".")
	})
}

// WithRepository adds the limits for GitHub's own hosts, except where the policy
// has its own under https. Listing one under dns doesn't lift them. repository
// is owner/name, or empty if not known.
func (e Effective) WithRepository(repository string) Effective {
	read := []string{"GET", "HEAD"}
	own := map[string][]string{
		"github.com":     {"/" + repository + "/*", "/" + repository + ".git/*"},
		"api.github.com": {"/repos/" + repository + "/*"},
	}
	listed := &names{https: e.HTTPS}
	e.HTTPS = slices.Clone(e.HTTPS)
	for _, host := range limitedHosts {
		if _, ok := listed.at(host); ok {
			continue
		}
		e.HTTPS = append(e.HTTPS, HTTPSRule{Host: host, Methods: &read})
		if repository != "" {
			paths := own[host]
			e.HTTPS = append(e.HTTPS, HTTPSRule{Host: host, Paths: &paths})
		}
	}
	return e
}

// Access is what a policy allows for one host.
type Access int

const (
	// Denied hosts can't be looked up or reached.
	Denied Access = iota
	// Limited hosts allow only some requests, so their traffic is decrypted.
	Limited
	// Open hosts allow any request. Their traffic isn't decrypted.
	Open
)

// Access returns what the policy allows for a host.
func (e *Effective) Access(host string) Access {
	switch rules, ok := (&names{e.DNS, e.HTTPS}).at(host); {
	case e.Blocks(host):
		return Denied
	case coversAny(runnerHosts, host) || coversAny(e.RunnerHosts, host) || isRunnerService(host):
		return Open
	case ok && rules != nil:
		return Limited
	case ok:
		return Open
	}
	return Denied
}

// Blocks reports whether the central blocklist has a host.
func (e *Effective) Blocks(host string) bool { return coversAny(e.Blocklist, host) }

// Destination returns the name for a host in a workflow's baseline. That is the
// wildcard that the policy lists for it, if there is one, or else the host. It
// is empty for hosts that every job needs. The services of hosted runners have a
// name, because a step has no use for them.
func (e *Effective) Destination(host string) string {
	if coversAny(RequiredHosts, host) || coversAny(e.RunnerHosts, host) {
		return ""
	}
	best := ""
	for _, p := range (&names{e.DNS, e.HTTPS}).patterns() {
		if strings.HasPrefix(p, "*") && len(p) > len(best) && HostMatches(p, host) {
			best = p
		}
	}
	return cmp.Or(best, host)
}

// AllowsHost reports whether the policy lets a job look up and reach a host.
func (e *Effective) AllowsHost(host string) bool { return e.Access(host) != Denied }

// AllowsRequest reports whether the policy allows a request. path must come
// from CleanPath.
func (e *Effective) AllowsRequest(host, method, path string) bool {
	switch e.Access(host) {
	case Denied:
		return false
	case Open:
		return true
	}
	// git fetches with POST, but that only reads.
	if method == "POST" && HostMatches("github.com", host) && strings.HasSuffix(path, "/git-upload-pack") {
		method = "GET"
	}
	rules, _ := (&names{e.DNS, e.HTTPS}).at(host)
	return slices.ContainsFunc(rules, func(r HTTPSRule) bool {
		return (r.Methods == nil || slices.Contains(*r.Methods, method)) &&
			(r.Paths == nil || slices.ContainsFunc(*r.Paths, func(p string) bool { return PathMatches(p, path) }))
	})
}

// names are the hosts that one policy allows.
type names struct {
	dns   []string
	https []HTTPSRule
}

// at returns what is allowed for a hostname, or for every name that a pattern
// covers. ok is false if nothing is. The rules are nil if any request is
// allowed. Otherwise they are those of the narrowest entry under https, which
// applies even if the host is under dns too.
func (n *names) at(host string) (rules []HTTPSRule, ok bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	best := ""
	for _, r := range n.https {
		if hostCovers(r.Host, host) && (best == "" || hostCovers(best, r.Host)) {
			best = r.Host
		}
	}
	if best == "" {
		return nil, coversAny(n.dns, host)
	}
	for _, r := range n.https {
		if r.Host == best {
			rules = append(rules, r)
		}
	}
	return rules, true
}

func coversAny(patterns []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return slices.ContainsFunc(patterns, func(p string) bool { return hostCovers(p, host) })
}
