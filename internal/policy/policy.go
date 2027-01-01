// Package policy defines the ci-guard policy file format and its validation.
//
// Central policies and a repository's .github/ci-policy.yml share one format.
// A local file can't contain match, but it can have rules for single jobs. Where
// there is a central policy or a maximum one, it can only tighten that.
package policy

import "slices"

// LocalFile is where a repository keeps its own policy.
const LocalFile = ".github/ci-policy.yml"

// Kind says where a policy file comes from, which decides what it may contain.
type Kind int

const (
	// Local is a repository's own .github/ci-policy.yml.
	Local Kind = iota
	// Central is a policy written by the platform team.
	Central
	// Maximum caps every repository's own policy where there is no policy
	// server. It covers every job, so it has no match.
	Maximum
)

func (k Kind) String() string {
	return [...]string{"local", "central", "maximum"}[k]
}

// Mode says whether a policy blocks or only reports.
type Mode string

const (
	ModeMonitor Mode = "monitor"
	ModeEnforce Mode = "enforce"
)

// DockerAccess is how much of Docker a job can use, from least to most.
type DockerAccess string

const (
	DockerNone       DockerAccess = "none"
	DockerBuild      DockerAccess = "build"
	DockerRestricted DockerAccess = "restricted"
	DockerFull       DockerAccess = "full"
)

// Policy is one policy file. A nil field was left out of the file, which
// differs from an empty one: an omitted list changes nothing, while an empty
// list allows nothing.
type Policy struct {
	Version        int
	Match          *Match
	Mode           *Mode
	DNS            *[]string
	HTTPS          *[]HTTPSRule
	Tetragon       *[]string
	Programs       *Programs
	Privileges     *Privileges
	BuildProxy     *bool
	KillOn         *[]string
	TLSVisibility  *TLSVisibility
	Credentials    *[]Credential
	RiskySettings  *RiskySettings
	ExpectedAlerts *[]ExpectedAlert
	// Jobs is only in a repository's own policy.
	Jobs []JobRules
}

// Match selects the jobs a central policy applies to. Every field present must
// match the job.
type Match struct {
	RepositoryID   string
	WorkflowRef    string
	JobWorkflowRef string
	EventName      []string
	// Job has the IDs of jobs. Unlike the rest, it isn't in the identity token.
	Job []string
}

// HTTPSRule is a host to decrypt, with the requests allowed to it. Nil methods
// or paths mean that the file doesn't limit them.
type HTTPSRule struct {
	Host    string    `json:"host"`
	Methods *[]string `json:"methods,omitempty"`
	Paths   *[]string `json:"paths,omitempty"`
}

// Privileges are the ways a step could become root.
type Privileges struct {
	Sudo   *bool
	Docker *DockerAccess
	// UserNamespaces lets steps make their own, in which they are root.
	UserNamespaces *bool
	// RareKernelFeatures are those that few programs need, but that attackers
	// often find bugs in: io_uring and unusual kinds of sockets.
	RareKernelFeatures *bool
}

// Programs says which programs a job's steps may run, by their real path. A path
// that ends with * covers every path that begins like it.
type Programs struct {
	// Allow is nil if every program may run.
	Allow *[]string `json:"allow,omitempty"`
	// Deny has those that may not run, even if Allow has them.
	Deny []string `json:"deny,omitempty"`
}

// Allows reports whether a program may run.
func (p *Programs) Allows(file string) bool {
	covers := func(pattern string) bool { return PathMatches(pattern, file) }
	return p == nil || (p.Allow == nil || slices.ContainsFunc(*p.Allow, covers)) && !slices.ContainsFunc(p.Deny, covers)
}

// TetragonPolicies are the names allowed under tetragon.
var TetragonPolicies = []string{EgressPolicy, SecretsPolicy, HiddenPolicy, ActionsPolicy, SourcePolicy}

const (
	EgressPolicy  = "proxy-only-egress"
	SecretsPolicy = "protect-secrets"
	// HiddenPolicy stops programs that run from memory or a deleted file.
	HiddenPolicy = "hidden-programs"
	// ActionsPolicy also covers the runner's own programs and its log.
	ActionsPolicy = "protect-actions"
	// SourcePolicy only raises alerts, whatever the mode is.
	SourcePolicy = "source-integrity"
)

// Alerts are the alert names, which are also the names allowed under kill_on.
var Alerts = []string{
	AlertRunnerMemory,
	AlertProcessMemory,
	AlertProcessEnvironment,
	AlertEBPF,
	AlertKernelModule,
	AlertCredentials,
	AlertRawSocket,
	AlertTampering,
	AlertRootGained,
	AlertHiddenProgram,
	AlertProgramNotAllowed,
	AlertKernelFeature,
	AlertRiskySetting,
	AlertActionChanged,
	AlertSourceChanged,
	AlertNewDestination,
	AlertNewProgram,
}

const (
	AlertRunnerMemory  = "runner-memory-access"
	AlertProcessMemory = "process-memory-access"
	// AlertProcessEnvironment means that a process read the environment
	// variables of another one, which can hold secrets.
	AlertProcessEnvironment = "process-environment-access"
	AlertEBPF               = "ebpf-load"
	AlertKernelModule       = "kernel-module-load"
	AlertCredentials        = "credential-access"
	AlertRawSocket          = "raw-socket"
	AlertTampering          = "tampering"
	// AlertRootGained means that a step ran a program as root, although its
	// policy doesn't allow that.
	AlertRootGained = "root-gained"
	// AlertHiddenProgram means that a program ran from memory, from a deleted
	// file or through the dynamic loader, which hides what it is.
	AlertHiddenProgram = "hidden-program"
	// AlertProgramNotAllowed means that a step ran a program that the policy's
	// list doesn't allow.
	AlertProgramNotAllowed = "program-not-allowed"
	// AlertKernelFeature means that a step used a part of the kernel that the
	// policy turns off.
	AlertKernelFeature = "kernel-feature-not-allowed"
	// AlertRiskySetting means that a step left a variable or a folder for later
	// steps that makes ordinary programs run something else.
	AlertRiskySetting = "risky-setting"
	// AlertActionChanged means that a step changed an action that the runner
	// had downloaded, or one of the runner's programs. Later steps use both.
	AlertActionChanged = "action-changed"
	// AlertSourceChanged means that a file from the repository was changed after
	// it was checked out.
	AlertSourceChanged = "source-changed"
	// AlertNewDestination means that a job used a destination that earlier runs
	// of its workflow didn't. The policy server finds these.
	AlertNewDestination = "new-destination"
	// AlertNewProgram is the same for a program that a job started.
	AlertNewProgram = "new-program"
)
