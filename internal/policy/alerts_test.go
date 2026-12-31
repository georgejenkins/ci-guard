package policy

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	page, err := os.ReadFile("../../docs/reference/alerts.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range CredentialFiles(nil) {
		if name := strings.TrimPrefix(c.Ending(), "/"); !strings.Contains(string(page), "`~/"+name+"`") && !strings.Contains(string(page), "`"+name+"`") {
			t.Errorf("docs/reference/alerts.md doesn't mention %s", c.File)
		}
	}
	risky := RiskySettingsOf(nil)
	for _, v := range risky.Variables {
		if !strings.Contains(string(page), "`"+v.Name+"`") {
			t.Errorf("docs/reference/alerts.md doesn't mention %s", v.Name)
		}
	}
	for _, p := range risky.Programs {
		if !strings.Contains(string(page), "`"+p+"`") {
			t.Errorf("docs/reference/alerts.md doesn't mention %s", p)
		}
	}
	for _, tt := range []struct {
		file, program string
		may, watched  bool
	}{
		{"/home/runner/.npmrc", "/usr/bin/node", true, true},
		{"/home/runner/work/a/a/.npmrc", "/usr/bin/cat", false, true},
		{"/root/.kube/config", "/usr/local/bin/kubectl", true, true},
		{"/home/runner/.kube/config", "/usr/bin/../../opt/az/bin/python3", true, true},
		{"/home/runner/.kube/config", "/usr/bin/python3", false, true},
		{"/home/runner/.config/gcloud/credentials.db", "/usr/lib/google-cloud-sdk/platform/bundledpythonunix/bin/python3", true, true},
		{"/home/runner/.git-credentials", "/usr/lib/git-core/git-credential-store", true, true},
		{"/home/runner/.git-credentials", "/usr/bin/gitx", false, true},
		{"/home/runner/readme", "/usr/bin/cat", false, false},
	} {
		if may, watched := MayRead(CredentialFiles(nil), tt.file, tt.program); may != tt.may || watched != tt.watched {
			t.Errorf("%s by %s: got %v %v", tt.file, tt.program, may, watched)
		}
	}
}

func TestCredentials(t *testing.T) {
	e := central(t, `
mode: enforce
credentials:
  - {file: ~/.config/acme/token, programs: [acme, "/opt/acme/*", ~/bin/acme2]}
  - {file: ~/.kube/config, programs: [k9s]}
  - {file: /etc/acme/key}
`)
	list := CredentialFiles(&e)
	for _, tt := range []struct {
		file, program string
		may, watched  bool
	}{
		{"/home/runner/.config/acme/token", "/usr/bin/acme", true, true},
		{"/root/.config/acme/token", "/opt/acme/v2/run", true, true},
		{"/github/home/.config/acme/token", "/home/runner/bin/acme2", true, true},
		{"/home/runner/.config/acme/token", "/tmp/acme2", false, true},
		{"/home/runner/.config/acme/token", "/opt/acme/../../tmp/x", false, true},
		{"/srv/.config/acme/token", "/usr/bin/acme", false, false},
		{"/home/runner/.kube/config", "/usr/bin/k9s", true, true},
		{"/home/runner/.kube/config", "/usr/bin/kubectl", true, true},
		{"/srv/.kube/config", "/usr/bin/k9s", false, true},
		{"/etc/acme/key", "/usr/bin/acme", false, true},
		{"/x/etc/acme/key", "/usr/bin/acme", false, false},
	} {
		if may, watched := MayRead(list, tt.file, tt.program); may != tt.may || watched != tt.watched {
			t.Errorf("%s by %s: got %v %v", tt.file, tt.program, may, watched)
		}
	}
}

func TestLocalCredentials(t *testing.T) {
	base := central(t, "mode: enforce\ncredentials:\n- {file: ~/.config/acme/token, programs: [acme]}")
	e, notApplied := Merge(base, local(t, `
credentials:
  - {file: ~/.config/other/token, programs: [other]}
  - {file: ~/.config/acme/token, programs: [evil, acme]}
  - {file: /home/runner/.npmrc, programs: [evil]}
  - {file: "*/config", programs: [evil]}
expected_alerts:
  - {alert: credential-access, program: evil, reason: it is fine}
`))
	if want := []string{
		"credentials: ~/.config/acme/token: programs: evil, because", "credentials: /home/runner/.npmrc: programs: evil, because",
		"expected_alerts: credential-access by evil, because",
	}; !slices.EqualFunc(notApplied, want, strings.HasPrefix) {
		t.Errorf("not applied: %q", notApplied)
	}
	if len(e.ExpectedAlerts) != 0 || len(base.Credentials) != 1 {
		t.Errorf("got %+v and %+v", e.ExpectedAlerts, base.Credentials)
	}
	for file, want := range map[string]bool{
		"/home/runner/.config/acme/token": false, "/home/runner/.npmrc": false, "/home/runner/.kube/config": false, "/srv/config": true,
	} {
		if may, watched := MayRead(CredentialFiles(&e), file, "/tmp/evil"); may != want || !watched {
			t.Errorf("%s: got %v %v", file, may, watched)
		}
	}
	if may, _ := MayRead(CredentialFiles(&e), "/home/runner/.config/other/token", "/usr/bin/other"); !may {
		t.Error("a repository can't say which programs read a file that only it watches")
	}
}

func TestExpectedAlerts(t *testing.T) {
	s, problems := ParseSettings([]byte("version: 1\nexpected_alerts:\n- {alert: risky-setting, detail: \"* sets GIT_SSH_COMMAND\", reason: deploy keys}\n"))
	if s == nil {
		t.Fatal(problems)
	}
	e := central(t, "mode: enforce\nexpected_alerts:\n- {alert: hidden-program, program: \"/opt/*/packer\", reason: it unpacks itself}\n")
	s.Apply(&e)
	for _, tt := range [][4]string{
		{AlertHiddenProgram, "/opt/tools/packer", "it ran from memory", "it unpacks itself"},
		{AlertHiddenProgram, "/tmp/packer", "it ran from memory", ""},
		{AlertHiddenProgram, "", "it ran from memory", ""},
		{AlertRawSocket, "/opt/tools/packer", "", ""},
		{AlertRiskySetting, "/usr/bin/bash", "GITHUB_ENV sets GIT_SSH_COMMAND", "deploy keys"},
		{AlertRiskySetting, "", "GITHUB_ENV sets GIT_SSH_COMMAND", "deploy keys"},
		{AlertRiskySetting, "/usr/bin/bash", "GITHUB_ENV sets LD_PRELOAD", ""},
	} {
		if got := e.Expected(tt[0], tt[1], tt[2]); got != tt[3] {
			t.Errorf("%q: got %q", tt, got)
		}
	}
	if got := (*Effective)(nil).Expected(AlertRiskySetting, "", ""); got != "" {
		t.Errorf("without a policy: %q", got)
	}
}

func TestTextMatches(t *testing.T) {
	for _, tt := range []struct {
		pattern, text string
		want          bool
	}{
		{"node", "node", true}, {"node", "nodejs", false}, {"node*", "nodejs", true}, {"*", "", true}, {"*js", "nodejs", true}, {"*js", "jsx", false},
		{"a*b*c", "a1b2c", true}, {"a*b*c", "abc", true}, {"a*b*c", "ac", false}, {"ab*b", "ab", false}, {"*b*", "abc", true}, {"a*a", "a", false}, {"[a]", "a", false},
	} {
		if got := textMatches(tt.pattern, tt.text); got != tt.want {
			t.Errorf("%s and %s: got %v", tt.pattern, tt.text, got)
		}
	}
}

func TestParseAlertSettings(t *testing.T) {
	for text, want := range map[string]string{
		"credentials: {file: ~/a}":                                                "error: credentials must be a list",
		"credentials: [{programs: [a]}]":                                          "error: file is missing",
		"credentials: [{file: a/b}]":                                              "error: a/b: write a whole path",
		"credentials: [{file: \"~/a/*\"}]":                                        "error: ~/a/*: a wildcard can only be the first folder",
		"credentials: [{file: ~/a/}]":                                             "error: ~/a/: write the path of a file",
		"credentials: [{file: ~/a/../b}]":                                         "error: ~/a/../b: write the path of a file",
		"credentials: [{file: \"~/a\\nb\"}]":                                      "error: ~/a\nb: this can't contain control characters",
		"credentials: [{file: ~/" + strings.Repeat("a", 120) + "}]":               "path is longer than 120",
		"credentials: [{file: ~/a}, {file: ~/a}]":                                 "error: ~/a is listed twice",
		"credentials: [{file: ~/a, programs: [bin/a]}]":                           "error: bin/a: write a name",
		"credentials: [{file: ~/a, programs: [\"*\"]}]":                           "warning: every program can read ~/a",
		"credentials: [{file: ~/a, path: b}]":                                     "error: unknown field",
		"expected_alerts: [{alert: x, program: a, reason: b}]":                    "error: alert must be one of",
		"expected_alerts: [{alert: runner-memory-access, program: a, reason: b}]": "error: runner-memory-access can't be expected",
		"expected_alerts: [{alert: action-changed, program: a, reason: b}]":       "error: action-changed can't be expected",
		"expected_alerts: [{alert: new-program, program: a, reason: b}]":          "error: for new-program, use detail",
		"expected_alerts: [{alert: raw-socket, reason: b}]":                       "error: add a program or a detail",
		"expected_alerts: [{alert: raw-socket, program: ping}]":                   "error: reason is missing",
		"expected_alerts: [{alert: raw-socket, program: ping, reason: \" \"}]":    "this is empty",
		"expected_alerts: [{alert: raw-socket, program: \"*\", reason: b}]":       "warning: this covers every raw-socket alert",
	} {
		_, problems := Parse([]byte("version: 1\nmode: enforce\n"+text), Maximum)
		if len(problems) != 1 || !strings.Contains(problems[0].String(), want) {
			t.Errorf("%s: got %v", text, problems)
		}
	}
	p, problems := Parse([]byte("version: 1\nmode: enforce\nexpected_alerts: [{alert: raw-socket, program: ping, reason: b}]"), Local)
	if p == nil || len(problems) != 1 || !strings.Contains(problems[0].Message, "where the platform team has a policy") {
		t.Errorf("in a local file: got %v", problems)
	}
}
