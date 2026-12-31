package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.yml", "version: 1\n")
	bad := write("bad.yml", "version: 1\nmode: x\n")
	empty := write("empty.yml", "")
	central := write("central.yml", "version: 1\nmatch: { repository_id: \"1\" }\n")

	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"valid", []string{"validate", good}, 0, "good.yml: valid local policy"},
		{"invalid", []string{"validate", bad}, 1, "bad.yml:2:7: error: mode must be one of"},
		{"problem without a line", []string{"validate", empty}, 1, "empty.yml: error: file is empty"},
		{"one of two invalid", []string{"validate", good, bad}, 1, "good.yml: valid"},
		{"central", []string{"validate", "--central", central}, 0, "valid central policy"},
		{"central file checked as local", []string{"validate", central}, 1, "match is only allowed"},
		{"maximum", []string{"validate", "--maximum", good}, 0, "valid maximum policy"},
		{"settings", []string{"validate", "--central", "../../examples/central/settings.yml"}, 0, "settings.yml: valid settings"},
		{"missing file", []string{"validate", filepath.Join(dir, "none.yml")}, 2, "no such file"},
		{"unknown command", []string{"apply"}, 2, "unknown command"},
		{"no command", nil, 2, "Usage"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			if code := run(tt.args, &out, &out); code != tt.code {
				t.Errorf("exit code %d, want %d", code, tt.code)
			}
			if !strings.Contains(out.String(), tt.want) {
				t.Errorf("got %q, want it to contain %q", out.String(), tt.want)
			}
		})
	}
}

func TestExplain(t *testing.T) {
	const examples = "../../examples/"
	ref := func(s string) []string {
		return []string{"explain", "--policies", examples + "central", "--repository", "example-org/api", "--repository-id", "456789",
			"--workflow-ref", "example-org/api/.github/workflows/build.yml@refs/" + s}
	}
	programs := filepath.Join(t.TempDir(), "programs.yml")
	if err := os.WriteFile(programs, []byte("version: 1\nprograms: {allow: [/usr/bin/git], deny: [/usr/bin/nc]}\nprivileges: {user_namespaces: false}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alerts := filepath.Join(t.TempDir(), "alerts.yml")
	if err := os.WriteFile(alerts, []byte("version: 1\ncredentials: [{file: ~/.config/acme/token, programs: [acme]}, {file: ~/.npmrc, programs: [cat]}]\nrisky_settings: {variables: [{name: LD_LIBRARY_PATH, safe_paths: [/tmp]}, {name: MINE}], programs: [helm]}\nexpected_alerts: [{alert: raw-socket, program: ping, reason: it checks hosts}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	maximum := filepath.Join(t.TempDir(), "maximum.yml")
	if err := os.WriteFile(maximum, []byte("version: 1\nmode: enforce\ncredentials: [{file: /etc/key}]\nrisky_settings: {variables: [{name: ACME_PATH, safe_paths: [/srv]}], programs: [kubectl]}\nexpected_alerts: [{alert: raw-socket, program: ping, detail: a*, reason: it checks hosts}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "bad.yml")
	if err := os.WriteFile(bad, []byte("version: 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		args []string
		code int
		want []string // each is part of one line, with spaces between columns
	}{
		{"local file", append(ref("heads/main"), "--local", examples+"local/ci-policy.yml"), 0, []string{
			"Central policy: build.yml", "mode enforce ../../examples/local/ci-policy.yml (build.yml says monitor)",
			"api.github.com GET on /repos/example-org/api/* build.yml, narrowed by", "registry.npmjs.org any request build.yml",
			"github.com GET, HEAD on any path; any method on /example-org/api/*, /example-org/api.git/* limits for GitHub's own hosts",
			"*.actions.githubusercontent.com any request needed by GitHub's runner", "webhook.site",
		}},
		{"pull request", append(ref("pull/3/merge"), "--event", "pull_request"), 0, []string{"Central policy: pull-request.yml", "docker none pull-request.yml", "Repository's own policy: none"}},
		{"no match", ref("heads/other"), 0, []string{"No central policy matches this job.", "docker build strict default"}},
		{"standalone", []string{"explain", "--maximum", examples + "standalone/maximum-policy.yml", "--repository", "example-org/api", "--local", examples + "local/ci-policy.yml"}, 0, []string{
			"api.github.com GET on /repos/example-org/api/* limits for GitHub's own hosts, narrowed by", "mode enforce",
		}},
		{"programs", append(ref("heads/main"), "--local", programs), 0, []string{
			"user_namespaces off " + programs, "rare_kernel_features on strict default", "the runner's own programs allowed", "/usr/bin/git allowed " + programs, "/usr/bin/nc denied " + programs,
		}},
		{"alerts", []string{"explain", "--maximum", maximum, "--repository", "example-org/api", "--local", alerts}, 0, []string{
			"/etc/key none " + maximum, "~/.config/acme/token acme " + alerts, "19 common files the tools that need them built in",
			"raw-socket by ping about a* it checks hosts " + maximum,
			"ACME_PATH with a path outside /srv " + maximum, "MINE any value " + alerts, "kubectl in a folder of PATH " + maximum, "helm in a folder of PATH " + alerts,
			"42 common variables with a risky value built in", "risky_settings: LD_LIBRARY_PATH: safe_paths: /tmp, because only",
			"credentials: ~/.npmrc: programs: cat, because only", "expected_alerts: raw-socket by ping, because only",
		}},
		{"invalid local file", append(ref("heads/main"), "--local", bad), 1, []string{"bad.yml:1:10: error: version must be 1"}},
		{"missing local file", append(ref("heads/main"), "--local", bad+"x"), 2, []string{"no such file"}},
		{"no policies", []string{"explain", "--repository", "a/b"}, 2, []string{"needs --repository and either"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			if code := run(tt.args, &out, &out); code != tt.code {
				t.Errorf("exit code %d, want %d", code, tt.code)
			}
			var lines []string
			for _, l := range strings.Split(out.String(), "\n") {
				lines = append(lines, strings.Join(strings.Fields(l), " "))
			}
			for _, want := range tt.want {
				if !strings.Contains(strings.Join(lines, "\n"), want) {
					t.Errorf("%q is missing from:\n%s", want, out.String())
				}
			}
		})
	}
}

func TestFirewall(t *testing.T) {
	maximum := filepath.Join(t.TempDir(), "maximum.yml")
	if err := os.WriteFile(maximum, []byte("version: 1\nmode: enforce\ndns: [pypi.org, '*.example.com']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"firewall", "--maximum", maximum, "--repository", "example-org/api"}
	var out, errs bytes.Buffer
	if code := run(append(args, "--server", "https://policy.example.org:8443"), &out, &errs); code != 0 {
		t.Fatalf("exit code %d: %s", code, errs.String())
	}
	for _, want := range []string{"mode: enforce\n", "  - pypi.org\n", "  - policy.example.org\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing from:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "*") || !strings.Contains(errs.String(), "*.example.com") {
		t.Errorf("wildcard: %s\n%s", out.String(), errs.String())
	}
	for _, bad := range [][]string{append(args, "--server", "policy.example.org"), {"firewall"}, {"explain", "--maximum", maximum, "--repository", "a/b", "--server", "https://x"}} {
		if code := run(bad, &out, &errs); code != 2 {
			t.Errorf("%q: exit code %d", bad, code)
		}
	}
}
