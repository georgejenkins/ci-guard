package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

const centralExample = `version: 1
match:
  repository_id: "456789"
  workflow_ref: example-org/api/.github/workflows/build.yml@refs/heads/main
  event_name: [push]
mode: monitor
dns: [registry.npmjs.org]
https:
  - host: api.github.com
    methods: [GET]
    paths: ["/repos/example-org/*"]
tetragon: [proxy-only-egress, protect-secrets]
privileges: { sudo: false, docker: build }
build_proxy: false
kill_on: []
tls_visibility: false
`

func TestParseCentralExample(t *testing.T) {
	pol, problems := Parse([]byte(centralExample), Central)
	if len(problems) != 0 {
		t.Fatalf("unexpected problems: %v", problems)
	}
	if pol.Match.RepositoryID != "456789" || *pol.Mode != ModeMonitor || *pol.Privileges.Docker != DockerBuild {
		t.Errorf("wrong values: %+v", pol)
	}
	if r := (*pol.HTTPS)[0]; r.Host != "api.github.com" || !slices.Equal(*r.Methods, []string{"GET"}) {
		t.Errorf("wrong https rule: %+v", r)
	}
	if pol.KillOn == nil || len(*pol.KillOn) != 0 {
		t.Errorf("an empty list must be kept as empty, got %v", pol.KillOn)
	}
}

func TestOmittedFieldsStayNil(t *testing.T) {
	pol, problems := Parse([]byte("version: 1\nmode: enforce\ndns: []\n"), Local)
	if len(problems) != 0 {
		t.Fatalf("unexpected problems: %v", problems)
	}
	if pol.DNS == nil || len(*pol.DNS) != 0 {
		t.Errorf("dns: [] must be an empty list, not omitted: %v", pol.DNS)
	}
	if pol.HTTPS != nil || pol.Tetragon != nil || pol.Privileges != nil || pol.KillOn != nil {
		t.Errorf("omitted fields must stay nil: %+v", pol)
	}
}

func TestParseProblems(t *testing.T) {
	tests := []struct {
		name string
		kind Kind
		in   string
		// want is found in one problem, written as "line:col: level: message".
		want string
	}{
		{"empty file", Local, "", "error: file is empty"},
		{"comment only", Local, "# nothing\n", "error: file is empty"},
		{"syntax error", Local, "version: [1\n", "error: line"},
		{"two documents", Local, "version: 1\n---\nversion: 1\n", "single YAML document"},
		{"not a mapping", Local, "- a\n", "1:1: error: the policy must be a set of fields"},
		{"missing version", Local, "mode: monitor\n", "version is missing"},
		{"wrong version", Local, "version: 2\n", "1:10: error: version must be 1"},
		{"quoted version", Local, "version: \"1\"\n", "version must be 1"},
		{"unknown field", Local, "version: 1\ndsn: []\n", `2:1: error: unknown field "dsn"`},
		{"duplicate field", Local, "version: 1\nmode: enforce\nmode: monitor\n", "3:1: error: mode is set twice"},
		{"null field", Local, "version: 1\ndns:\n", "2:1: error: dns has no value"},
		{"alias", Local, "version: 1\ndns: &a [example.com]\ntetragon: *a\n", "aliases aren't allowed"},
		{"merge key", Local, "version: 1\nprivileges: { <<: { sudo: true } }\n", `unknown field "<<"`},
		{"match in local", Local, "version: 1\nmatch: { repository_id: \"1\" }\n", "match is only allowed in a central policy"},
		{"no match in central", Central, "version: 1\n", "match is missing"},
		{"empty match", Central, "version: 1\nmatch: {}\n", "match is empty"},
		{"unquoted id", Central, "version: 1\nmatch: { repository_id: 456789 }\n", "repository_id must be text"},
		{"name as id", Central, "version: 1\nmatch: { repository_id: example-org/api }\n", "numeric ID"},
		{"display name", Central, "version: 1\nmatch: { workflow: Build }\n", `unknown field "workflow"`},
		{"sub", Central, "version: 1\nmatch: { sub: x }\n", `unknown field "sub"`},
		{"ref without @", Central, "version: 1\nmatch: { workflow_ref: a/b/.github/workflows/c.yml }\n", "workflow_ref must look like"},
		{"ref wildcard owner", Central, "version: 1\nmatch: { workflow_ref: \"*/b/.github/workflows/c.yml@refs/heads/main\" }\n", "workflow_ref must look like"},
		{"ref wildcard middle", Central, "version: 1\nmatch: { workflow_ref: \"a/b/.github/workflows/c.yml@refs/*/main\" }\n", "wildcard can only be the last character"},
		{"no repository id", Central, "version: 1\nmatch: { event_name: [push] }\n", "warning: add repository_id"},
		{"bad mode", Local, "version: 1\nmode: audit\n", "mode must be one of: monitor, enforce"},
		{"dns not a list", Local, "version: 1\ndns: example.com\n", "dns must be a list"},
		{"dns number", Local, "version: 1\ndns: [1]\n", "each dns entry must be text"},
		{"ip address", Local, "version: 1\ndns: [192.0.2.1]\n", "IP addresses aren't allowed"},
		{"ipv6 address", Local, "version: 1\ndns: [\"2001:db8::1\"]\n", "IP addresses aren't allowed"},
		{"url", Local, "version: 1\ndns: [\"https://example.com\"]\n", "without a scheme"},
		{"path in host", Local, "version: 1\ndns: [example.com/x]\n", "without a path"},
		{"port", Local, "version: 1\ndns: [\"example.com:443\"]\n", "without a port"},
		{"upper case host", Local, "version: 1\ndns: [Example.com]\n", "lower case: example.com"},
		{"trailing dot", Local, "version: 1\ndns: [example.com.]\n", "trailing dot"},
		{"single label", Local, "version: 1\ndns: [localhost]\n", "full hostname"},
		{"wildcard tld", Local, "version: 1\ndns: [\"*.com\"]\n", "whole top-level domain"},
		{"bare wildcard", Local, "version: 1\ndns: [\"*\"]\n", "wildcard can only be the first label"},
		{"wildcard middle", Local, "version: 1\ndns: [\"a.*.com\"]\n", "wildcard can only be the first label"},
		{"wildcard partial", Local, "version: 1\ndns: [\"*foo.example.com\"]\n", "wildcard can only be the first label"},
		{"numeric tld", Local, "version: 1\ndns: [\"127.1\"]\n", "can't be a number"},
		{"shared domain", Local, "version: 1\ndns: [\"*.blob.core.windows.net\"]\n", "warning: *.blob.core.windows.net: anyone can create"},
		{"parent of shared domain", Local, "version: 1\ndns: [\"*.windows.net\"]\n", "warning: *.windows.net: anyone can create"},
		{"public suffix", Local, "version: 1\ndns: [\"*.co.uk\"]\n", "2:7: warning: *.co.uk: anyone can create names under co.uk"},
		{"shared domain of the public suffix list", Local, "version: 1\nhttps: [{ host: \"*.fly.dev\" }]\n", "warning: *.fly.dev: anyone can create names under fly.dev"},
		{"shared domain of AWS", Local, "version: 1\ndns: [\"*.lambda-url.us-east-1.on.aws\"]\n", "under on.aws"},
		{"duplicate dns", Local, "version: 1\ndns: [a.example, a.example]\n", "warning: a.example is listed twice"},
		{"dns covered by https", Local, "version: 1\ndns: [a.example]\nhttps: [{ host: a.example }]\n", "2:7: warning: a.example is already covered"},
		{"duplicate https", Local, "version: 1\nhttps: [{ host: a.example }, { host: a.example }]\n", "combine the entries"},
		{"https without host", Local, "version: 1\nhttps: [{ methods: [GET] }]\n", "host is missing"},
		{"lower case method", Local, "version: 1\nhttps: [{ host: a.example, methods: [get] }]\n", "upper case: GET"},
		{"unknown method", Local, "version: 1\nhttps: [{ host: a.example, methods: [FETCH] }]\n", "isn't a supported HTTP method"},
		{"connect method", Local, "version: 1\nhttps: [{ host: a.example, methods: [CONNECT] }]\n", "isn't a supported HTTP method"},
		{"relative path", Local, "version: 1\nhttps: [{ host: a.example, paths: [x] }]\n", "must start with /"},
		{"query", Local, "version: 1\nhttps: [{ host: a.example, paths: [\"/x?y\"] }]\n", "query string"},
		{"escaped path", Local, "version: 1\nhttps: [{ host: a.example, paths: [\"/%2e%2e/x\"] }]\n", "write paths decoded"},
		{"dot segments", Local, "version: 1\nhttps: [{ host: a.example, paths: [\"/a/../b\"] }]\n", ". or .. segments"},
		{"path wildcard middle", Local, "version: 1\nhttps: [{ host: a.example, paths: [\"/a/*/b\"] }]\n", "last character of a path"},
		{"graphql", Local, "version: 1\nhttps: [{ host: api.github.com }]\n", "warning: this allows POST /graphql"},
		{"graphql by wildcard", Local, "version: 1\nhttps: [{ host: \"*.github.com\", methods: [POST], paths: [\"/g*\"] }]\n", "warning: this allows POST /graphql"},
		{"unknown tetragon", Local, "version: 1\ntetragon: [block-all]\n", "unknown tetragon entry"},
		{"unknown alert", Local, "version: 1\nkill_on: [everything]\n", "unknown kill_on entry"},
		{"sudo text", Local, "version: 1\nprivileges: { sudo: \"no\" }\n", "sudo must be true or false"},
		{"sudo yes", Local, "version: 1\nprivileges: { sudo: yes }\n", "sudo must be true or false"},
		{"sudo on", Local, "version: 1\nprivileges: { sudo: true }\n", "warning: steps can become root"},
		{"namespaces text", Local, "version: 1\nprivileges: { user_namespaces: none }\n", "user_namespaces must be true or false"},
		{"rare features text", Local, "version: 1\nprivileges: { rare_kernel_features: 0 }\n", "rare_kernel_features must be true or false"},
		{"programs as a list", Local, "version: 1\nprograms: [/usr/bin/git]\n", "programs must be a set of fields"},
		{"empty programs", Local, "version: 1\nprograms: {}\n", "programs has neither allow nor deny"},
		{"name of a program", Local, "version: 1\nprograms: { allow: [git] }\n", "2:21: error: git: write the whole path"},
		{"another user's home", Local, "version: 1\nprograms: { allow: [\"~root/x\"] }\n", "write the whole path"},
		{"folder of programs", Local, "version: 1\nprograms: { allow: [/usr/bin/] }\n", "add * to cover everything"},
		{"program wildcard middle", Local, "version: 1\nprograms: { deny: [\"/usr/*/git\"] }\n", "last character of a path"},
		{"program with dots", Local, "version: 1\nprograms: { deny: [/usr/../git] }\n", ". or .. or empty parts"},
		{"program with two slashes", Local, "version: 1\nprograms: { deny: [//usr/bin/git] }\n", ". or .. or empty parts"},
		{"program with a line break", Local, "version: 1\nprograms: { deny: [\"/usr\\nx\"] }\n", "control characters"},
		{"long program", Local, "version: 1\nprograms: { deny: [/" + strings.Repeat("x", 250) + "] }\n", "longer than 250"},
		{"program twice", Local, "version: 1\nprograms: { deny: [/home/runner/x, ~/x] }\n", "warning: ~/x is listed twice"},
		{"folder that steps can write to", Local, "version: 1\nprograms: { allow: [\"~/work/*\"] }\n", "warning: /home/runner/work/* is in /home/runner, where steps can put"},
		{"parent of such a folder", Local, "version: 1\nprograms: { allow: [\"/usr/*\"] }\n", "warning: /usr/* covers /usr/share/dotnet, where"},
		{"beginning of such a folder", Local, "version: 1\nprograms: { allow: [\"/tmp*\"] }\n", "warning: /tmp* covers /tmp, where"},
		{"only denied programs", Central, "version: 1\nmatch: { repository_id: \"1\" }\nprograms: { deny: [/usr/bin/nc] }\n", "warning: without programs.allow"},
		{"programs with namespaces", Central, "version: 1\nmatch: { repository_id: \"1\" }\nprograms: { allow: [/usr/bin/git] }\n", "3:11: warning: in a user namespace"},
		{"docker full", Local, "version: 1\nprivileges: { docker: full }\n", "warning: steps can become root"},
		{"docker unknown", Local, "version: 1\nprivileges: { docker: yes }\n", "docker must be one of"},
		{"no mode in local", Local, "version: 1\n", "warning: mode is missing, so this policy uses enforce, unless the platform team's"},
		{"no mode in maximum", Maximum, "version: 1\n", "warning: mode is missing, so this policy uses enforce"},
		{"jobs in central", Central, "version: 1\nmatch: { repository_id: \"1\" }\njobs: {}\n", "jobs is only allowed in a repository's own policy"},
		{"jobs in maximum", Maximum, "version: 1\njobs: { ci.yml/a: {} }\n", "jobs is only allowed in a repository's own policy"},
		{"jobs as a list", Local, "version: 1\njobs: [ci.yml/a]\n", "jobs must be a set of fields"},
		{"job without a workflow", Local, "version: 1\njobs: { build: {} }\n", `2:9: error: "build" isn't a job; write the workflow's file name`},
		{"job with a path", Local, "version: 1\njobs: { .github/workflows/ci.yml/a: {} }\n", "isn't a job"},
		{"job with a wildcard", Local, "version: 1\njobs: { ci.yml/build-*: {} }\n", "isn't a job"},
		{"every workflow", Local, "version: 1\njobs: { \"*/build\": {} }\n", "isn't a job"},
		{"job twice", Local, "version: 1\njobs:\n  ci.yml/a: {}\n  ci.yml/a: {}\n", "4:3: error: ci.yml/a is set twice"},
		{"job without a value", Local, "version: 1\njobs:\n  ci.yml/a:\n", "the entry for ci.yml/a must be a set of fields"},
		{"alias for a job", Local, "version: 1\njobs:\n  ci.yml/a: &a {}\n  ci.yml/b: *a\n", "aliases aren't allowed"},
		{"job with a match", Local, "version: 1\njobs: { ci.yml/a: { match: {} } }\n", `unknown field "match"`},
		{"job with jobs", Local, "version: 1\njobs: { ci.yml/a: { jobs: {} } }\n", `unknown field "jobs"`},
		{"mistake in a job", Local, "version: 1\njobs:\n  ci.yml/a: { dns: [localhost] }\n", "3:21: error: localhost"},
		{"no job in match", Central, "version: 1\nmatch: { repository_id: \"1\", job: [] }\n", "job is empty"},
		{"job of a workflow in match", Central, "version: 1\nmatch: { repository_id: \"1\", job: [ci.yml/a] }\n", `"ci.yml/a" isn't the ID of a job`},
		{"job of any workflow", Central, "version: 1\nmatch: { repository_id: \"1\", job: [a] }\n", "warning: add workflow_ref: any workflow can have"},
		{"tls visibility", Local, "version: 1\ntls_visibility: some\n", "tls_visibility must be true, false or all"},
		{"tls visibility as a list", Central, "version: 1\nmatch: {repository_id: \"1\"}\ntls_visibility: [all]\n", "tls_visibility must be true, false or all"},
		{"too large", Local, "version: 1\n#" + strings.Repeat("x", MaxFileSize), "larger than"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pol, problems := Parse([]byte(tt.in), tt.kind)
			if !slices.ContainsFunc(problems, func(p Problem) bool { return strings.Contains(p.String(), tt.want) }) {
				t.Errorf("got %v, want a problem containing %q", problems, tt.want)
			}
			if HasErrors(problems) != (pol == nil) {
				t.Errorf("policy must be returned only without errors: policy=%v problems=%v", pol, problems)
			}
		})
	}
}

func TestSharedDomain(t *testing.T) {
	for base, want := range map[string]string{
		// Whoever has the domain decides which names are below it.
		"example.com": "", "example.co.uk": "", "app.fly.dev": "", "internal.example": "", "corp.internal": "", "npmjs.org": "",
		"co.uk": "co.uk", "com.au": "com.au", "fly.dev": "fly.dev", "onrender.com": "onrender.com", "gitlab.io": "gitlab.io",
		"on.aws": "on.aws", "github.io": "github.io", "user.github.io": "github.io", "azure.com": "cloudapp.azure.com",
	} {
		if got := sharedDomain(base); got != want {
			t.Errorf("%s: got %q, want %q", base, got, want)
		}
	}
}

func TestProgramsWithoutWarnings(t *testing.T) {
	p, problems := Parse([]byte("version: 1\nmatch: { repository_id: \"1\" }\nmode: monitor\nprograms: { allow: [/usr/bin/git, \"/usr/lib/git-core/*\"], deny: [~/x] }\nprivileges: { user_namespaces: false }\n"), Central)
	if len(problems) > 0 || !slices.Equal(p.Programs.Deny, []string{"/home/runner/x"}) || len(*p.Programs.Allow) != 2 {
		t.Errorf("got %+v, %v", p, problems)
	}
}

func TestReportsEveryProblem(t *testing.T) {
	_, problems := Parse([]byte("version: 3\nmode: x\ndns: [a]\n"), Local)
	if len(problems) != 3 {
		t.Errorf("got %d problems, want 3: %v", len(problems), problems)
	}
}

func TestExamples(t *testing.T) {
	for dir, kind := range map[string]Kind{"central": Central, "local": Local, "standalone": Maximum} {
		files, err := filepath.Glob(filepath.Join("../../examples", dir, "*.yml"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no examples in %s (%v)", dir, err)
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			_, problems := Parse(data, kind)
			if filepath.Base(f) == SettingsFile {
				_, problems = ParseSettings(data)
			}
			if len(problems) != 0 {
				t.Errorf("%s: %v", f, problems)
			}
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(centralExample))
	f.Add([]byte("version: 1\ndns: &a [*a]\n"))
	f.Add([]byte("? [a]\n: b\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		// Fail rather than hang if an input takes far too long.
		timer := time.AfterFunc(2*time.Second, func() { panic(fmt.Sprintf("slow input: %q", data)) })
		defer timer.Stop()
		ParseSettings(data)
		for _, kind := range []Kind{Local, Central, Maximum} {
			pol, problems := Parse(data, kind)
			if HasErrors(problems) != (pol == nil) {
				t.Errorf("policy and errors disagree: %v %v", pol, problems)
			}
			if pol != nil && kind == Local && pol.Match != nil {
				t.Error("local policy contains a central-only field")
			}
		}
	})
}

// Each job has to start with ci-guard, except where the command is all it needs.
// With a policy server, only the guard job can have an identity.
func TestExampleWorkflows(t *testing.T) {
	files, err := filepath.Glob("../../examples/workflows/*.yml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows (%v)", err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var workflow struct {
			Permissions map[string]string
			Jobs        map[string]struct {
				Needs       any
				Uses        string
				Permissions map[string]string
				Steps       []struct {
					Uses string
					With map[string]string
				}
			}
		}
		if err := yaml.Unmarshal(data, &workflow); err != nil || len(workflow.Jobs) == 0 {
			t.Errorf("%s: %v", f, err)
		}
		if workflow.Permissions["id-token"] != "" {
			t.Errorf("%s: every job can identify itself", f)
		}
		guard := workflow.Jobs["guard"]
		for name, job := range workflow.Jobs {
			if job.Uses != "" {
				if name != "guard" || job.Permissions["id-token"] != "write" || !strings.HasPrefix(job.Uses, "example-org/ci-guard/.github/workflows/identify.yml@") {
					t.Errorf("%s: the job %s isn't a guard job", f, name)
				}
				continue
			}
			first := job.Steps[0].Uses
			own := strings.HasPrefix(first, "example-org/ci-guard@")
			if !own && !strings.HasPrefix(first, "georgejenkins/ci-guard@") && !strings.HasPrefix(filepath.Base(f), "check-") {
				t.Errorf("%s: the job %s starts with %q", f, name, first)
			}
			if own && (guard.Uses == "" || job.Needs != "guard" || job.Steps[0].With["ticket"] != "${{ fromJSON(needs.guard.outputs.tickets)[github.job] }}") {
				t.Errorf("%s: the job %s has no ticket", f, name)
			}
			if own && job.Permissions["id-token"] != "" {
				t.Errorf("%s: the job %s can identify itself", f, name)
			}
		}
	}
}
