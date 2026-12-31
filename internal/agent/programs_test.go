package agent

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

func TestRealPrograms(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := func(name string) string { return filepath.Join(dir, name) }
	for name, content := range map[string]string{
		"runner/bin/Runner.Worker": "\x7fELF...", "runner/bin/run.sh": "#!/bin/sh", "runner/bin/Runner.Sdk.dll": "MZ", "runner/bin/empty": "",
		"cache/externals/node24/bin/node": "\x7fELF", "cache/externals/node24/README": "#!", "usr/bin/nc.openbsd": "\x7fELF", "usr/bin/git": "\x7fELF",
	} {
		if err := os.MkdirAll(filepath.Dir(at(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at(name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{
		"runner/externals": "cache/externals", "bin": "usr/bin", "usr/bin/nc": "alternatives", "alternatives": "usr/bin/nc.openbsd",
		"cache/externals/node24/bin/npm": "cache/externals/node24/README",
	} {
		if err := os.Symlink(at(to), at(link)); err != nil {
			t.Fatal(err)
		}
	}
	r := &runner{root: at("runner")}
	if p, err := r.realPrograms(nil); p != nil || err != nil {
		t.Errorf("without a list: got %+v, %v", p, err)
	}
	p, err := r.realPrograms(&policy.Programs{Allow: &[]string{at("bin") + "/*", at("bin") + "/gi*", at("missing"), "/*"}, Deny: []string{at("bin/nc"), at("usr/bin/git")}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{at("bin/nc"), at("usr/bin/git"), at("usr/bin/nc.openbsd")}; !slices.Equal(p.Deny, want) {
		t.Errorf("denied: %q", p.Deny)
	}
	want := []string{at("bin") + "/*", at("bin") + "/gi*", at("missing"), "/*", at("usr/bin") + "/*", at("usr/bin") + "/gi*",
		"/usr/lib/ci-guard/ci-guard-agent", at("runner/bin/Runner.Worker"), at("runner/bin/run.sh"), at("cache/externals/node24/bin/node")}
	if !slices.Equal(*p.Allow, want) {
		t.Errorf("allowed: %q", *p.Allow)
	}
	if p, err := r.realPrograms(&policy.Programs{Deny: []string{"/x"}}); err != nil || p.Allow != nil || len(p.Deny) != 1 {
		t.Errorf("only denied programs: got %+v, %v", p, err)
	}
	if _, err := (&runner{root: at("none")}).realPrograms(&policy.Programs{Allow: new([]string)}); err == nil {
		t.Error("without the runner's folder, a list would stop it")
	}
}
