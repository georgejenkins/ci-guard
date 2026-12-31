// Package tetragon runs an unmodified Tetragon and turns its events into
// records for the monitor.
package tetragon

import (
	"embed"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"go.yaml.in/yaml/v3"
)

//go:embed policies/*.yaml
var policyFiles embed.FS

const (
	connectionsPolicy = "ci-guard-connections"
	dnsPolicy         = "ci-guard-dns"
	attributionPolicy = "ci-guard-attribution"
	secretsPolicy     = "ci-guard-protect-secrets"
	egressPolicy      = "ci-guard-proxy-only-egress"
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
	// Egress blocks connections that the gateway doesn't handle, except to
	// Addresses.
	Egress    bool
	Addresses []netip.Prefix
}

func (p *Protection) policies() ([]tracingPolicy, error) {
	if len(p.Runner) == 0 || len(p.RunnerPIDs) == 0 || len(p.Guard) == 0 {
		return nil, errors.New("the processes to protect are unknown")
	}
	for _, path := range append(slices.Clone(p.Runner), p.RunnerRoot) {
		// It goes into a quoted YAML string.
		if path == "" || strings.ContainsAny(path, "\"\\\n{}") {
			return nil, fmt.Errorf("unexpected characters in the runner's path %q", path)
		}
	}
	values := map[string]string{
		"RUNNER": `"` + strings.Join(p.Runner, `", "`) + `"`, "RUNNER_ROOT": p.RunnerRoot,
		"RUNNER_PIDS": numbers(p.RunnerPIDs, "%d"), "RUNNER_IDS": numbers(p.RunnerPIDs, `"%d"`), "GUARD_IDS": numbers(p.Guard, `"%d"`),
	}
	secrets, err := read(secretsPolicy, "protect-secrets", tetragon.TracingPolicyMode_TP_MODE_ENFORCE, values)
	if err == nil && !p.Secrets {
		secrets, err = secrets.withoutBlocking()
	}
	if err != nil || !p.Egress {
		return []tracingPolicy{secrets}, err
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
	return []tracingPolicy{secrets, egress}, err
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
	text := string(data)
	for k, v := range values {
		text = strings.ReplaceAll(text, "{{"+k+"}}", v)
	}
	return tracingPolicy{name, text, mode}, err
}

func numbers(list []int, format string) string {
	var out []string
	for _, n := range list {
		out = append(out, fmt.Sprintf(format, n))
	}
	return strings.Join(out, ", ")
}
