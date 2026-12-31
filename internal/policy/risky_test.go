package policy

import (
	"slices"
	"strings"
	"testing"
)

func TestRiskyVariable(t *testing.T) {
	e := central(t, `
mode: enforce
risky_settings:
  variables:
    - name: ACME_*
    - {name: TOOL_OPTIONS, words: ["--plugin*"]}
    - {name: LD_LIBRARY_PATH, safe_paths: [~/intel]}
    - {name: NODE_TLS_REJECT_UNAUTHORIZED, words: ["false"]}
  programs: [kubectl, git]
`)
	r := RiskySettingsOf(&e)
	for _, tt := range []struct{ name, value, want string }{
		{"ACME_secret", "x", "ACME_*"},
		{"ACME_", " ", ""},
		{"XACME_", "x", ""},
		{"TOOL_OPTIONS", "-v --plugin=/tmp/x", "TOOL_OPTIONS"},
		{"TOOL_OPTIONS", "-v x--plugin", ""},
		{"NODE_TLS_REJECT_UNAUTHORIZED", "0", "NODE_TLS_REJECT_UNAUTHORIZED"},
		{"NODE_TLS_REJECT_UNAUTHORIZED", "false", "NODE_TLS_REJECT_UNAUTHORIZED"},
		{"NODE_TLS_REJECT_UNAUTHORIZED", "1", ""},
		{"LD_LIBRARY_PATH", "/opt/x/lib:/usr/lib", ""},
		{"LD_LIBRARY_PATH", "/home/runner/intel/lib:/opt/x", ""},
		{"LD_LIBRARY_PATH", "/home/runner/intel", ""},
		{"LD_LIBRARY_PATH", "/home/runner/intelx", "LD_LIBRARY_PATH"},
		{"LD_LIBRARY_PATH", "/home/runner/intel/../x", "LD_LIBRARY_PATH"},
		{"LD_LIBRARY_PATH", "/opt/x;/tmp/x", "LD_LIBRARY_PATH"},
		{"LD_LIBRARY_PATH", "/optx", "LD_LIBRARY_PATH"},
		{"LD_LIBRARY_PATH", "lib", "LD_LIBRARY_PATH"},
		{"SSL_CERT_DIR", "/etc/ssl/certs/", ""},
	} {
		if got := r.Variable(tt.name, tt.value); got != tt.want {
			t.Errorf("%s=%s: got %q", tt.name, tt.value, got)
		}
	}
	known := builtIn().RiskySettings.Programs
	if want := append(slices.Clone(known), "kubectl"); !slices.Equal(r.Programs, want) || slices.Contains(RiskySettingsOf(nil).Programs, "kubectl") {
		t.Errorf("got the programs %q", r.Programs)
	}
}

func TestLocalRiskySettings(t *testing.T) {
	base := central(t, "mode: enforce\nrisky_settings: {variables: [{name: ACME_PATH, safe_paths: [/srv/acme]}], programs: [helm]}")
	e, notApplied := Merge(base, local(t, `
risky_settings:
  variables:
    - {name: LD_LIBRARY_PATH, safe_paths: [/opt/x, /tmp, ~/lib]}
    - {name: GIT_SSH, safe_paths: [/tmp]}
    - {name: ACME_PATH, safe_paths: [/srv/acme/bin]}
    - {name: ACME_HOME, safe_paths: [/tmp]}
    - {name: "LD_*", safe_paths: [/tmp]}
    - {name: NODE_TLS_REJECT_UNAUTHORIZED, words: [no]}
    - name: MINE
  programs: [kubectl]
`))
	want := []string{
		"risky_settings: LD_LIBRARY_PATH: safe_paths: /tmp, because only the platform team can",
		"risky_settings: LD_LIBRARY_PATH: safe_paths: ~/lib, because", "risky_settings: GIT_SSH: safe_paths: /tmp, because",
	}
	if !slices.EqualFunc(notApplied, want, strings.HasPrefix) {
		t.Errorf("not applied: %q", notApplied)
	}
	r := RiskySettingsOf(&e)
	for _, tt := range []struct {
		name, value string
		risky       bool
	}{
		{"LD_LIBRARY_PATH", "/tmp", true},
		{"LD_PRELOAD", "/tmp/x", true},
		{"GIT_SSH", "/tmp/x", true},
		{"ACME_PATH", "/srv/acme/lib", true}, // narrower than the central policy
		{"ACME_PATH", "/srv/acme/bin/x", false},
		{"ACME_HOME", "/tmp/x", false},
		{"ACME_HOME", "/x", true},
		{"NODE_TLS_REJECT_UNAUTHORIZED", "0", true},
		{"NODE_TLS_REJECT_UNAUTHORIZED", "no", true},
		{"MINE", "x", true},
	} {
		if got := r.Variable(tt.name, tt.value); (got != "") != tt.risky {
			t.Errorf("%s=%s: got %q", tt.name, tt.value, got)
		}
	}
	if !slices.Equal(e.RiskySettings.Programs, []string{"helm", "kubectl"}) || len(base.RiskySettings.Variables) != 1 || len(base.RiskySettings.Programs) != 1 {
		t.Errorf("got %+v from %+v", e.RiskySettings, base.RiskySettings)
	}
}

func TestSharedRiskySettings(t *testing.T) {
	s, problems := ParseSettings([]byte("version: 1\nrisky_settings: {variables: [{name: LD_LIBRARY_PATH, safe_paths: [/srv/a]}], programs: [helm]}\n"))
	if s == nil {
		t.Fatal(problems)
	}
	e := central(t, "mode: enforce\nrisky_settings: {variables: [{name: LD_LIBRARY_PATH, safe_paths: [/srv/b]}], programs: [kubectl]}")
	s.Apply(&e)
	r := RiskySettingsOf(&e)
	if r.Variable("LD_LIBRARY_PATH", "/srv/a:/srv/b/lib:/opt/x") != "" || r.Variable("LD_LIBRARY_PATH", "/srv/c") == "" || !slices.Equal(e.RiskySettings.Programs, []string{"helm", "kubectl"}) {
		t.Errorf("got %+v", e.RiskySettings)
	}
	if len(s.RiskySettings.Variables) != 1 || len(s.RiskySettings.Programs) != 1 {
		t.Errorf("the settings changed: %+v", s.RiskySettings)
	}
}

func TestParseRiskySettings(t *testing.T) {
	variable := func(s string) string { return "{variables: [" + s + "]}" }
	for text, want := range map[string]string{
		"[LD_PRELOAD]":                                      "error: risky_settings must",
		"{names: [a]}":                                      "error: unknown field",
		"{variables: LD_PRELOAD}":                           "error: variables must be a list",
		variable("{words: [a]}"):                            "error: name is missing",
		variable("{name: \"\"}"):                            "error: : name is empty",
		variable("{name: A=1}"):                             "error: A=1: write only the variable's name",
		variable("{name: \"A*B\"}"):                         "error: A*B: a wildcard can only be the last character",
		variable("{name: \"*\"}"):                           "error: *: this would cover every variable",
		variable("{name: A}, {name: A}"):                    "error: A is listed twice",
		variable("{name: A, words: []}"):                    "error: words is empty",
		variable("{name: A, words: [a b]}"):                 "error: a b: write one word",
		variable("{name: A, safe_paths: [lib]}"):            "error: lib: write a whole path",
		variable("{name: A, safe_paths: [/]}"):              "error: /: write the path of a file or a folder",
		variable("{name: A, safe_paths: [/a/]}"):            "error: /a/: write the path of a file or a folder",
		variable("{name: A, safe_paths: [/a/../b]}"):        "error: /a/../b: write the path of a file or a folder",
		variable("{name: A, safe_paths: [~/]}"):             "error: ~/: write the path of a file or a folder",
		variable("{name: A, safe_paths: [\"/a/*\"]}"):       "error: /a/*: wildcards aren't needed",
		variable("{name: A, words: [a], safe_paths: [/a]}"): "error: use words or safe_paths, not both",
		variable("{name: GIT_SSH, safe_paths: [/a]}"):       "warning: ci-guard reports GIT_SSH with any value",
		variable("{name: BASH_FUNC_x, words: [a]}"):         "warning: ci-guard reports BASH_FUNC_x with any value",
		"{programs: [/usr/bin/git]}":                        "error: /usr/bin/git: write only the program's name",
		"{programs: [\"kube*\"]}":                           "error: kube*: write only the program's name",
	} {
		_, problems := Parse([]byte("version: 1\nmode: enforce\nrisky_settings: "+text), Maximum)
		if len(problems) != 1 || !strings.Contains(problems[0].String(), want) {
			t.Errorf("%s: got %v", text, problems)
		}
	}
	if _, problems := Parse([]byte("version: 1\nmode: enforce\nrisky_settings: {variables: [{name: LD_LIBRARY_PATH, safe_paths: [~/intel, /srv/x]}, {name: GIT_SSH}], programs: [kubectl]}"), Local); len(problems) != 0 {
		t.Errorf("got %v", problems)
	}
}
