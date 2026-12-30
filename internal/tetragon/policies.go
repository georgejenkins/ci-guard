// Package tetragon runs an unmodified Tetragon and turns its events into
// records for the monitor.
package tetragon

import (
	"embed"
	"fmt"
	"strings"
)

//go:embed policies/*.yaml
var policyFiles embed.FS

const (
	connectionsPolicy = "ci-guard-connections"
	secretsPolicy     = "ci-guard-protect-secrets"
	dockerPolicy      = "ci-guard-docker-clients"
)

// policies returns the tracing policies to load, by name.
func policies(runnerRoot string) (map[string]string, error) {
	// The path goes into a quoted YAML string.
	if strings.ContainsAny(runnerRoot, "\"\\\n{}") {
		return nil, fmt.Errorf("unexpected characters in the runner's path %q", runnerRoot)
	}
	out := make(map[string]string)
	for name, file := range map[string]string{
		connectionsPolicy: "connections",
		secretsPolicy:     "protect-secrets",
		dockerPolicy:      "docker-clients",
	} {
		data, err := policyFiles.ReadFile("policies/" + file + ".yaml")
		if err != nil {
			return nil, err
		}
		out[name] = strings.ReplaceAll(string(data), "{{RUNNER_ROOT}}", runnerRoot)
	}
	return out, nil
}
