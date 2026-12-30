package policy

import "slices"

// Effective is the policy that applies to a job, with every field decided.
type Effective struct {
	Mode          Mode         `json:"mode"`
	DNS           []string     `json:"dns"`
	HTTPS         []HTTPSRule  `json:"https"`
	Tetragon      []string     `json:"tetragon"`
	Sudo          bool         `json:"sudo"`
	Docker        DockerAccess `json:"docker"`
	BuildProxy    bool         `json:"build_proxy"`
	KillOn        []string     `json:"kill_on"`
	TLSVisibility bool         `json:"tls_visibility"`
}

// StrictDefault applies to a job that no central policy matches. It allows
// only the hosts that the GitHub runner itself needs.
func StrictDefault() Effective {
	return Effective{
		Mode:     ModeEnforce,
		DNS:      []string{},
		HTTPS:    []HTTPSRule{},
		Tetragon: []string{"proxy-only-egress", "protect-secrets"},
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
	set(&e.BuildProxy, p.BuildProxy)
	set(&e.TLSVisibility, p.TLSVisibility)
	if p.Privileges != nil {
		set(&e.Sudo, p.Privileges.Sudo)
		set(&e.Docker, p.Privileges.Docker)
	}
	return e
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

// AllowsHost reports whether the policy lets a job look up and reach a host.
func (e Effective) AllowsHost(host string) bool {
	matches := func(pattern string) bool { return HostMatches(pattern, host) }
	return slices.ContainsFunc(RequiredHosts, matches) || slices.ContainsFunc(e.DNS, matches) ||
		slices.ContainsFunc(e.HTTPS, func(r HTTPSRule) bool { return matches(r.Host) })
}
