package policy

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const jobsExample = `
mode: enforce
dns: [example.com]
https:
  - {host: registry.npmjs.org, methods: [GET]}
privileges: {sudo: false, docker: none}
programs: {allow: [/usr/bin/git], deny: [/usr/bin/nc]}
risky_settings: {variables: [{name: ACME}], programs: [kubectl]}
kill_on: [raw-socket]
jobs:
  ci.yml/go:
    privileges: {sudo: true}
    programs: {allow: ["/usr/bin/*"]}
    risky_settings: {variables: []}
  ci.yml/*: {mode: monitor, tls_visibility: all}
  ci.yml/same: {}
  release.yml/publish:
    https: [{host: uploads.github.com, methods: [POST]}]
    kill_on: []
`

func TestForJob(t *testing.T) {
	p := local(t, jobsExample)
	before := local(t, jobsExample)
	for _, tt := range []struct {
		workflow, job, entry string
		check                func(e Effective) bool
	}{
		// What an entry doesn't name stays, down to each privilege.
		{"ci.yml", "go", "ci.yml/go", func(e Effective) bool {
			return e.Mode == ModeEnforce && e.Sudo && e.Docker == DockerNone && e.AllowsHost("example.com") && e.AllowsHost("registry.npmjs.org") &&
				e.Programs.Allows("/usr/bin/curl") && !e.Programs.Allows("/usr/bin/nc") && len(e.RiskySettings.Variables) == 0 && len(e.RiskySettings.Programs) == 1
		}},
		// A field that it names is replaced, not extended.
		{"release.yml", "publish", "release.yml/publish", func(e Effective) bool {
			return e.AllowsHost("uploads.github.com") && !e.AllowsHost("registry.npmjs.org") && e.AllowsHost("example.com") && len(e.KillOn) == 0 && !e.Sudo
		}},
		{"ci.yml", "docs", "ci.yml/*", func(e Effective) bool { return e.Mode == ModeMonitor && !e.Sudo && e.TLSVisibility == VisibilityAll }},
		{"ci.yml", "same", "ci.yml/same", func(e Effective) bool { return e.Mode == ModeEnforce }},
		{"release.yml", "build", "", func(e Effective) bool { return e.Mode == ModeEnforce && e.AllowsHost("registry.npmjs.org") }},
		{"other.yml", "go", "", func(e Effective) bool { return !e.Sudo }},
		{"", "go", "", func(e Effective) bool { return !e.Sudo }},
		{"release.yml", "", "", func(e Effective) bool { return !e.AllowsHost("uploads.github.com") }},
	} {
		got, entry := p.ForJob(tt.workflow, tt.job)
		if entry != tt.entry || got.Jobs != nil || !tt.check(Resolve(got)) {
			t.Errorf("%s/%s: got entry %q, %+v", tt.workflow, tt.job, entry, Resolve(got))
		}
	}
	if !reflect.DeepEqual(p, before) {
		t.Error("finding a job's rules changed the policy")
	}
}

// Rules for one job can't get around a central policy either.
func TestJobsOnlyTighten(t *testing.T) {
	base := central(t, "mode: enforce\ndns: [registry.npmjs.org, example.com]\nprivileges: {docker: none}")
	p, _ := local(t, "jobs:\n  ci.yml/a: {mode: monitor, dns: [example.com, evil.example], build_proxy: true, privileges: {sudo: true, docker: full}}").ForJob("ci.yml", "a")
	e, notApplied := Merge(base, p)
	if e.Mode != ModeEnforce || e.Sudo || e.Docker != DockerNone || e.BuildProxy || e.AllowsHost("evil.example") || e.AllowsHost("registry.npmjs.org") || !e.AllowsHost("example.com") {
		t.Errorf("got %+v", e)
	}
	if all := strings.Join(notApplied, "\n"); len(notApplied) != 5 || !strings.Contains(all, "build_proxy: true") || !strings.Contains(all, "evil.example") {
		t.Errorf("not applied: %s", all)
	}
}

func TestCheckJobs(t *testing.T) {
	folder := fstest.MapFS{
		"ci.yml":      {Data: []byte("jobs: {go: {runs-on: x}}")},
		"release.yml": {Data: []byte("jobs: {go: {uses: ./.github/workflows/x.yml}}")},
		"broken.yml":  {Data: []byte("jobs: [")},
	}
	p := local(t, "jobs:\n  ci.yml/go: {}\n  ci.yml/*: {}\n  ci.yml/og: {}\n  release.yml/called: {}\n  broken.yml/a: {}\n  gone.yml/*: {}\n")
	var got []string
	for _, pr := range p.CheckJobs(folder) {
		got = append(got, pr.String())
	}
	if want := []string{
		"5:3: warning: this has no effect, because ci.yml has no job with the ID og",
		"8:3: warning: this has no effect, because there is no workflow file gone.yml",
	}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestWorkflowFile(t *testing.T) {
	for ref, want := range map[string]string{
		"example-org/api/.github/workflows/ci.yml@refs/heads/main":            "ci.yml",
		"Example-Org/API/.github/workflows/ci.yaml@refs/pull/7/merge":         "ci.yaml",
		"example-org/api/.github/workflows/a@b.yml@refs/heads/x@refs/heads/y": "a@b.yml",
		"example-org/other/.github/workflows/ci.yml@refs/heads/main":          "",
		"example-org/api/.github/workflows/@refs/heads/main":                  "",
		"example-org/api/.github/workflows/ci.yml":                            "",
		"": "",
	} {
		if got := WorkflowFile("example-org/api", ref); got != want {
			t.Errorf("%s: got %q, want %q", ref, got, want)
		}
	}
	if got := WorkflowFile("", "/.github/workflows/ci.yml@refs/heads/main"); got != "" {
		t.Errorf("without a repository: got %q", got)
	}
}
