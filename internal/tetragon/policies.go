// Package tetragon runs an unmodified Tetragon and turns its events into
// records for the monitor.
package tetragon

import (
	"cmp"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/monitor"
)

//go:embed policies/*.yaml
var policyFiles embed.FS

const (
	connectionsPolicy = "ci-guard-connections"
	dnsPolicy         = "ci-guard-dns"
	attributionPolicy = "ci-guard-attribution"
	secretsPolicy     = "ci-guard-protect-secrets"
	hiddenPolicy      = "ci-guard-hidden-programs"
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
	// Hidden blocks programs that have no file.
	Hidden bool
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
	// Changed is called when a process other than the runner is about to change
	// one, or was stopped. It gets both names if the file is moved.
	Changed func(t time.Time, chain monitor.Chain, blocked bool, paths ...string)
}

// Device returns the kernel's own number for a device that stat returned.
func Device(st uint64) uint32 { return unix.Major(st)<<20 | unix.Minor(st) }

func (f *Files) policy(runner []int) (tracingPolicy, error) {
	mode, options, action := tetragon.TracingPolicyMode_TP_MODE_MONITOR_ONLY, "", "action: Post"
	if f.Block {
		mode = tetragon.TracingPolicyMode_TP_MODE_ENFORCE
		options = `{name: "policy-mode", value: "enforce"}, {name: "disable-kprobe-multi", value: "1"}`
		action = "action: Override, argError: -1"
	}
	return read(runnerPolicy, "runner-files", mode, map[string]string{
		"OPTIONS": options, "ACTION": "{" + action + "}",
		"RUNNER_PIDS": items(runner, "%d"), "INODES": items(f.Inodes, `"%d"`), "DEVICES": items(f.Devices, `"%d"`),
	})
}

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
	values := map[string]string{
		"RUNNER": `"` + strings.Join(p.Runner, `", "`) + `"`, "RUNNER_ROOT": p.RunnerRoot,
		"RUNNER_PIDS": items(p.RunnerPIDs, "%d"), "RUNNER_IDS": items(p.RunnerPIDs, `"%d"`), "GUARD_IDS": items(p.Guard, `"%d"`),
		"TOKENS": items(watchedEnds(), `"%s"`), "SETTINGS": items(watchedStarts(p.Temp), `"%s"`),
	}
	secrets, err := read(secretsPolicy, "protect-secrets", tetragon.TracingPolicyMode_TP_MODE_ENFORCE, values)
	if err == nil && !p.Secrets {
		secrets, err = secrets.withoutBlocking()
	}
	list := []tracingPolicy{secrets}
	if err == nil && p.Hidden {
		var hidden tracingPolicy
		hidden, err = read(hiddenPolicy, "hidden-programs", tetragon.TracingPolicyMode_TP_MODE_ENFORCE, values)
		list = append(list, hidden)
	}
	if err == nil && p.Files != nil {
		var files tracingPolicy
		files, err = p.Files.policy(p.RunnerPIDs)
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
	egress, err := read(egressPolicy, "proxy-only-egress", tetragon.TracingPolicyMode_TP_MODE_ENFORCE, map[string]string{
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

func read(name, file string, mode tetragon.TracingPolicyMode, values map[string]string) (tracingPolicy, error) {
	data, err := policyFiles.ReadFile("policies/" + file + ".yaml")
	var pairs []string
	for k, v := range values {
		pairs = append(pairs, "{{"+k+"}}", v)
	}
	return tracingPolicy{name, strings.NewReplacer(pairs...).Replace(string(data)), mode}, err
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
	files, _ = quote(files)
	folders, _ = quote(folders)
	for len(files) > 0 {
		n, size := 0, 0
		for n < len(files) && size < maxFileNames {
			size += len(files[n]) + 2
			n++
		}
		p, err := read(filesPolicy+"-"+strconv.Itoa(number+len(list)), "source-files", tetragon.TracingPolicyMode_TP_MODE_MONITOR_ONLY, map[string]string{
			"NAME": filesPolicy + "-" + strconv.Itoa(number+len(list)), "FILES": strings.Join(files[:n], ", "),
			"FILES_AND_FOLDERS": strings.Join(slices.Concat(files[:n], folders), ", "),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, p)
		files, folders = files[n:], nil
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
