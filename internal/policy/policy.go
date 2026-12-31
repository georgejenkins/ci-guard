// Package policy defines the ci-guard policy file format and its validation.
//
// Central policies and a repository's .github/ci-policy.yml share one format.
// A local file can't contain match, and can only tighten the central policy.
package policy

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
	Version       int
	Match         *Match
	Mode          *Mode
	DNS           *[]string
	HTTPS         *[]HTTPSRule
	Tetragon      *[]string
	Privileges    *Privileges
	BuildProxy    *bool
	KillOn        *[]string
	TLSVisibility *bool
}

// Match selects the jobs a central policy applies to. Every field present must
// match the job's identity token.
type Match struct {
	RepositoryID   string
	WorkflowRef    string
	JobWorkflowRef string
	EventName      []string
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
}

// TetragonPolicies are the names allowed under tetragon.
var TetragonPolicies = []string{EgressPolicy, SecretsPolicy, ActionsPolicy, SourcePolicy}

const (
	EgressPolicy  = "proxy-only-egress"
	SecretsPolicy = "protect-secrets"
	// ActionsPolicy also covers the runner's own programs and its log.
	ActionsPolicy = "protect-actions"
	// SourcePolicy only raises alerts, whatever the mode is.
	SourcePolicy = "source-integrity"
)

// Alerts are the alert names, which are also the names allowed under kill_on.
var Alerts = []string{
	AlertRunnerMemory,
	AlertProcessMemory,
	AlertEBPF,
	AlertKernelModule,
	AlertCredentials,
	AlertRawSocket,
	AlertTampering,
	AlertRootGained,
	AlertActionChanged,
	AlertSourceChanged,
	AlertNewDestination,
	AlertNewProgram,
}

const (
	AlertRunnerMemory  = "runner-memory-access"
	AlertProcessMemory = "process-memory-access"
	AlertEBPF          = "ebpf-load"
	AlertKernelModule  = "kernel-module-load"
	AlertCredentials   = "credential-access"
	AlertRawSocket     = "raw-socket"
	AlertTampering     = "tampering"
	// AlertRootGained means that a step ran a program as root, although its
	// policy doesn't allow that.
	AlertRootGained = "root-gained"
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
