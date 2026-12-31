// Package tetragon runs an unmodified Tetragon and turns its events into
// records for the monitor.
package tetragon

import (
	"cmp"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"
	"unicode/utf8"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

//go:embed policies/*.yaml
var policyFiles embed.FS

const (
	connectionsPolicy = "ci-guard-connections"
	dnsPolicy         = "ci-guard-dns"
	attributionPolicy = "ci-guard-attribution"
	secretsPolicy     = "ci-guard-protect-secrets"
	programsPolicy    = "ci-guard-programs"
	featuresPolicy    = "ci-guard-kernel-features"
	egressPolicy      = "ci-guard-proxy-only-egress"
	checkoutPolicy    = "ci-guard-source-checkout"
	filesPolicy       = "ci-guard-source-files" // with a number
	runnerPolicy      = "ci-guard-runner-files"
)

// tracingPolicy is one of Tetragon's policies.
type tracingPolicy struct {
	name, yaml string
	mode       tetragon.TracingPolicyMode
}

// recording returns the policies that only record what happens.
func recording() (list []tracingPolicy, err error) {
	for name, file := range map[string]string{
		connectionsPolicy: "connections",
		dnsPolicy:         "dns",
		attributionPolicy: "attribution",
	} {
		p, err := read(name, file, tetragon.TracingPolicyMode_TP_MODE_MONITOR_ONLY, nil)
		if err != nil {
			return nil, err
		}
		list = append(list, p)
	}
	return list, nil
}

// Protection says what the policies that can block are for.
type Protection struct {
	// Runner is the program that runs the job and the one that started it, and
	// RunnerRoot the runner's folder.
	Runner     []string
	RunnerRoot string
	// RunnerPIDs are the processes of the runner, and Guard those of ci-guard.
	// The first of them is the agent.
	RunnerPIDs, Guard []int
	// Secrets blocks access to the runner's secrets. Without it, there are only
	// alerts.
	Secrets bool
	// Hidden blocks programs that have no file, or none that can be named.
	Hidden bool
	// Programs are those that may run, by their real paths. It is nil if all of
	// them may.
	Programs *policy.Programs
	// NoNamespaces and NoRareFeatures are as in policy.Effective.
	NoNamespaces, NoRareFeatures bool
	// Restrict blocks what the three fields above don't allow. Without it, there
	// are only alerts.
	Restrict bool
	// Credentials are the files with secrets to watch. If it is nil, they are
	// those that ci-guard knows.
	Credentials []policy.Credential
	// Temp is the runner's temporary folder, or empty.
	Temp string
	// SettingOpened is called when a process opens a file for writing that the
	// runner reads after the step, such as GITHUB_ENV. It gets the file's name.
	SettingOpened func(t time.Time, chain monitor.Chain, name string)
	// Egress blocks connections that the gateway doesn't handle, except to
	// Addresses.
	Egress    bool
	Addresses []netip.Prefix
	// Files is nil if there are none to protect.
	Files *Files
}

// Files are those that only the runner may change.
type Files struct {
	// Inodes are the numbers of the files, and of the folders that lead to
	// them. Devices are their file systems, as Device returns them.
	Inodes  []uint64
	Devices []uint32
	// Block stops others. Without it, there are only alerts.
	Block bool
	// Secrets are the paths of the files with the runner's credentials, by inode
	// number. Protection.Secrets is about them.
	Secrets map[uint64]string
	// Changed is called when a process other than the runner is about to change
	// one, or was stopped. It gets both names if the file is moved.
	Changed func(t time.Time, chain monitor.Chain, blocked bool, paths ...string)
}

// Device returns the kernel's own number for a device that stat returned.
func Device(st uint64) uint32 { return unix.Major(st)<<20 | unix.Minor(st) }

func (f *Files) policy(runner []int, blockSecrets bool) (tracingPolicy, error) {
	mode, options := tetragon.TracingPolicyMode_TP_MODE_MONITOR_ONLY, ""
	if f.Block || blockSecrets && len(f.Secrets) > 0 {
		mode, options = tetragon.TracingPolicyMode_TP_MODE_ENFORCE, `{name: "policy-mode", value: "enforce"}, `
	}
	_, _, action := blocking(f.Block)
	_, _, secretAction := blocking(blockSecrets)
	return read(runnerPolicy, "runner-files", mode, map[string]any{
		"OPTIONS": options, "ACTION": action, "SECRET_ACTION": secretAction,
		"SECRETS":     items(slices.Sorted(maps.Keys(f.Secrets)), `"%d"`),
		"RUNNER_PIDS": items(runner, "%d"), "INODES": items(f.Inodes, `"%d"`), "DEVICES": items(f.Devices, `"%d"`),
	})
}

// blocking returns what a policy needs that either stops everything it matches
// or only reports it.
func blocking(block bool) (mode tetragon.TracingPolicyMode, options, action string) {
	if !block {
		return tetragon.TracingPolicyMode_TP_MODE_MONITOR_ONLY, "", "{action: Post}"
	}
	return tetragon.TracingPolicyMode_TP_MODE_ENFORCE,
		`{name: "policy-mode", value: "enforce"}, {name: "disable-kprobe-multi", value: "1"}`, "{action: Override, argError: -1}"
}

// condition is one that a program has to meet.
type condition struct {
	Arg              int // 0 is its path and 3 its number of links
	Operator, Values string
}

// allowed returns the programs that may run. Each has to meet all conditions of
// one of the lists.
func (p *Protection) allowed() (out [][]condition) {
	paths := func(list []string, exact, prefix string) (out []condition) {
		var names, beginnings []string
		for _, s := range list {
			if b, ok := strings.CutSuffix(s, "*"); ok {
				beginnings = append(beginnings, b)
			} else {
				names = append(names, s)
			}
		}
		if names, _ = quote(names); len(names) > 0 {
			out = append(out, condition{0, exact, strings.Join(names, ", ")})
		}
		if beginnings, _ = quote(beginnings); len(beginnings) > 0 {
			out = append(out, condition{0, prefix, strings.Join(beginnings, ", ")})
		}
		return out
	}
	list, rest := []string{"/*"}, []condition(nil)
	if p.blocksPrograms() {
		if p.Programs.Allow != nil {
			list = *p.Programs.Allow
		}
		rest = paths(p.Programs.Deny, "NotEqual", "NotPrefix")
	}
	if p.Hidden {
		rest = append(rest, condition{3, "NotEqual", `"0"`})
	}
	for _, c := range paths(list, "Equal", "Prefix") {
		out = append(out, append([]condition{c}, rest...))
	}
	return out
}

func (p *Protection) blocksPrograms() bool { return p.Restrict && p.Programs != nil }

func (p *Protection) policies() ([]tracingPolicy, error) {
	if len(p.Runner) == 0 || len(p.RunnerPIDs) == 0 || len(p.Guard) == 0 {
		return nil, errors.New("the processes to protect are unknown")
	}
	for _, path := range append(slices.Clone(p.Runner), p.RunnerRoot, cmp.Or(p.Temp, "/")) {
		// It goes into a quoted YAML string.
		if path == "" || strings.ContainsAny(path, "\"\\\n{}") {
			return nil, fmt.Errorf("unexpected characters in the runner's path %q", path)
		}
	}
	values := map[string]any{
		"RUNNER": `"` + strings.Join(p.Runner, `", "`) + `"`, "RUNNER_ROOT": p.RunnerRoot,
		"RUNNER_PIDS": items(p.RunnerPIDs, "%d"), "RUNNER_IDS": items(p.RunnerPIDs, `"%d"`), "GUARD_IDS": items(p.Guard, `"%d"`),
		"TOKENS": strings.Join(p.watchedEnds(), ", "), "SETTINGS": items(watchedStarts(p.Temp), `"%s"`),
	}
	secrets, err := read(secretsPolicy, "protect-secrets", tetragon.TracingPolicyMode_TP_MODE_ENFORCE, values)
	if err == nil && !p.Secrets {
		secrets, err = secrets.withoutBlocking()
	}
	list := []tracingPolicy{secrets}
	if err == nil && (p.Hidden || p.blocksPrograms()) {
		values["ALLOWED"], values["PASS"] = p.allowed(), "NoPost"
		if p.blocksPrograms() {
			values["PASS"] = "Post"
		}
		var programs tracingPolicy
		programs, err = read(programsPolicy, "programs", tetragon.TracingPolicyMode_TP_MODE_ENFORCE, values)
		list = append(list, programs)
	}
	if err == nil && (p.NoNamespaces || p.NoRareFeatures) {
		mode, options, action := blocking(p.Restrict)
		values["OPTIONS"], values["ACTION"] = options, action
		values["NAMESPACES"], values["RARE"] = p.NoNamespaces, p.NoRareFeatures
		var features tracingPolicy
		features, err = read(featuresPolicy, "kernel-features", mode, values)
		list = append(list, features)
	}
	if err == nil && p.Files != nil {
		var files tracingPolicy
		files, err = p.Files.policy(p.RunnerPIDs, p.Secrets)
		list = append(list, files)
	}
	if err != nil || !p.Egress {
		return list, err
	}
	var addresses []string
	for _, a := range p.Addresses {
		addresses = append(addresses, `"`+a.String()+`"`)
		if a.Addr().Is4() {
			// Programs can also use IPv4 through an IPv6 socket.
			addresses = append(addresses, fmt.Sprintf(`"::ffff:%s/%d"`, a.Addr(), a.Bits()+96))
		}
	}
	egress, err := read(egressPolicy, "proxy-only-egress", tetragon.TracingPolicyMode_TP_MODE_ENFORCE, map[string]any{
		"AGENT": strconv.Itoa(p.Guard[0]), "ADDRESSES": strings.Join(addresses, ", "),
	})
	return append(list, egress), err
}

// withoutBlocking leaves out what blocks. Tetragon's own monitor mode would do
// as well, but it takes several seconds longer to load, because each hook then
// still needs a program of its own.
func (p tracingPolicy) withoutBlocking() (tracingPolicy, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(p.yaml), &doc); err != nil {
		return p, err
	}
	spec, _ := doc["spec"].(map[string]any)
	delete(spec, "options")
	hooks, _ := spec["kprobes"].([]any)
	for _, h := range hooks {
		hook, _ := h.(map[string]any)
		selectors, _ := hook["selectors"].([]any)
		hook["selectors"] = slices.DeleteFunc(selectors, func(s any) bool {
			selector, _ := s.(map[string]any)
			return selector["matchActions"] != nil
		})
	}
	data, err := yaml.Marshal(doc)
	return tracingPolicy{p.name, string(data), tetragon.TracingPolicyMode_TP_MODE_MONITOR_ONLY}, err
}

func read(name, file string, mode tetragon.TracingPolicyMode, values map[string]any) (tracingPolicy, error) {
	t, err := template.New(file+".yaml").Option("missingkey=error").ParseFS(policyFiles, "policies/"+file+".yaml")
	if err != nil {
		return tracingPolicy{}, err
	}
	var b strings.Builder
	err = t.Execute(&b, values)
	return tracingPolicy{name, b.String(), mode}, err
}

const (
	// MaxFiles is how many files and folders Tetragon can watch. Its memory use
	// grows by about 40 MB for each thousand.
	MaxFiles = 10000
	// maxFileNames keeps a policy below the 4 MB that Tetragon accepts. Each
	// name is in it four times.
	maxFileNames = 800 << 10
)

// quote writes strings for a YAML list. It leaves out those that Tetragon can't
// match.
func quote(list []string) (out []string, size int) {
	for _, s := range list {
		if len(s) > 4000 || !utf8.ValidString(s) {
			continue
		}
		data, _ := json.Marshal(s) // also valid YAML
		out = append(out, string(data))
		size += len(data) + 2
	}
	return out, size
}

// watchFiles returns the policies that report changes to files, and to folders
// that are moved as a whole.
func watchFiles(number int, files, folders []string) (list []tracingPolicy, err error) {
	names, _ := quote(slices.Concat(files, folders))
	for len(names) > 0 {
		n, size := 0, 0
		for n < len(names) && size < maxFileNames {
			size += len(names[n]) + 2
			n++
		}
		p, err := read(filesPolicy+"-"+strconv.Itoa(number+len(list)), "source-files", tetragon.TracingPolicyMode_TP_MODE_MONITOR_ONLY, map[string]any{
			"NAME": filesPolicy + "-" + strconv.Itoa(number+len(list)), "FILES": strings.Join(names[:n], ", "),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, p)
		names = names[n:]
	}
	return list, nil
}

// items writes a YAML list, without the brackets.
func items[T any](list []T, format string) string {
	var out []string
	for _, n := range list {
		out = append(out, fmt.Sprintf(format, n))
	}
	return strings.Join(out, ", ")
}
