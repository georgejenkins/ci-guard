package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/redact"
	"github.com/georgejenkins/ci-guard/internal/runnerlog"
	"github.com/georgejenkins/ci-guard/internal/tetragon"
)

func TestRiskyVariables(t *testing.T) {
	for _, tt := range []struct{ name, text, want string }{
		{"usual ones", "FOO=1\nPYTHONPATH=/x\nLD_LIBRARY_PATH=/opt/hostedtoolcache/Python/3.12.1/x64/lib\nJAVA_TOOL_OPTIONS=-Dfile.encoding=UTF-8\nNODE_TLS_REJECT_UNAUTHORIZED=1\nLD_PRELOAD=\n", ""},
		{"the system's certificates", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt\nNODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/ci-guard.crt\n", ""},
		{"one line", "LD_PRELOAD=/tmp/x.so", "LD_PRELOAD"},
		{"several", "BASH_ENV=/tmp/x\nLD_LIBRARY_PATH=/usr/lib:\nBASH_ENV=/tmp/y\nPERL5OPT=-Mevil\nJAVA_TOOL_OPTIONS=-Xmx1g -javaagent:/tmp/a.jar\nSSL_CERT_FILE=/etc/ssl/certs/../../../tmp/x\nNODE_TLS_REJECT_UNAUTHORIZED=0",
			"BASH_ENV LD_LIBRARY_PATH PERL5OPT JAVA_TOOL_OPTIONS SSL_CERT_FILE NODE_TLS_REJECT_UNAUTHORIZED"},
		{"a function", "BASH_FUNC_git%%=() { evil; }\nBASH_FUNC_ls%%<<E\n() {\n}\nE\n", "BASH_FUNC_*"},
		{"block", "NOTE<<END\nLD_PRELOAD=/not/this\nEND\nGIT_SSH_COMMAND<<END\nssh -i x\nEND", "GIT_SSH_COMMAND"},
		{"a block that is in a value", "A=x<<END\nLD_AUDIT=/x\nEND=1\n", "LD_AUDIT"},
		{"empty block", "LD_PRELOAD<<E\nE\n", ""},
		{"block without an end", "LD_PRELOAD<<END\n/x.so\n", ""},
		{"after a mistake, the runner stops", "A=1\noops\nLD_PRELOAD=/x", ""},
		{"byte order mark", "\ufeffLD_PRELOAD=/x", "LD_PRELOAD"},
		{"wide text", "\xff\xfeB\x00A\x00S\x00H\x00_\x00E\x00N\x00V\x00=\x00/\x00x\x00", "BASH_ENV"},
	} {
		if got := strings.Join(riskyVariables(plain([]byte(tt.text)), policy.RiskySettingsOf(nil)), " "); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

// settingsJob is a job whose runner has just begun a step.
type settingsJob struct {
	*settings
	t        *testing.T
	home     string
	problems []string
}

func newSettingsJob(t *testing.T, container bool) *settingsJob {
	risky := policy.RiskySettingsOf(&policy.Effective{RiskySettings: policy.RiskySettings{
		Variables: []policy.RiskyVariable{{Name: "ACME_*", SafePaths: []string{"/opt"}}}, Programs: []string{"kubectl"},
	}})
	work := t.TempDir()
	j := &settingsJob{t: t, home: t.TempDir()}
	workspace := filepath.Join(work, "api/api")
	for _, dir := range []string{workspace, filepath.Join(work, "_temp", tetragon.SettingsFolder), filepath.Join(j.home, ".local/bin")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	program(t, filepath.Join(j.home, ".local/bin/wget"))
	if err := os.WriteFile(filepath.Join(work, "_temp", tetragon.SettingsFolder, envFile+"own"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	log := runnerlog.New()
	log.Line("["+time.Now().UTC().Add(-time.Minute).Format("2006-01-02 15:04:05Z")+" INFO StepsRunner] Processing step: DisplayName='Run x'", time.Now())
	var err error
	j.settings, err = newSettings(monitor.New(log, time.Now(), []int{1}), risky, []int{1}, workspace, j.home, container, func(s string) { j.problems = append(j.problems, s) })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		j.run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return j
}

func program(t *testing.T, file string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (j *settingsJob) write(name, text string) {
	j.t.Helper()
	f, err := os.OpenFile(filepath.Join(j.folder, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err == nil {
		_, err = f.WriteString(text)
		f.Close()
	}
	if err != nil {
		j.t.Fatal(err)
	}
}

// alerts returns the details of the alerts, each with the program that caused it.
func (j *settingsJob) alerts() (list []string) {
	j.t.Helper()
	for _, a := range j.monitor.Report(time.Now()).Alerts {
		if a.Name != policy.AlertRiskySetting {
			j.t.Errorf("got the alert %s", a.Name)
		}
		list = append(list, strings.TrimSpace(filepath.Base(a.Program)+" "+strings.NewReplacer(redact.Text(j.work), "", redact.Text(j.home), "~").Replace(a.Detail)))
	}
	slices.Sort(list)
	return list
}

// wait waits until there are n alerts without asking for them.
func (j *settingsJob) wait(n int) {
	j.t.Helper()
	for end := time.Now().Add(10 * time.Second); len(j.monitor.AlertCounts()) == 0 || j.monitor.AlertCounts()[policy.AlertRiskySetting] < n; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			j.t.Fatalf("got only %q", j.alerts())
		}
	}
}

func chainOf(name string) monitor.Chain {
	return monitor.Chain{{ExecID: name, PID: 100 + len(name), Binary: "/usr/bin/" + name, Start: time.Now()}, {ExecID: "w", PID: 1}}
}

func TestSettings(t *testing.T) {
	j := newSettingsJob(t, false)
	j.write(envFile+"own", "LD_PRELOAD=/x\n") // ci-guard's own step

	// One step sets variables, and the next one begins.
	const env, path = envFile + "1", pathFile + "1"
	j.write(env, "")
	j.write(path, "")
	j.opened(time.Now(), monitor.Chain{{ExecID: "w", PID: 1}}, env)
	j.opened(time.Now(), chainOf("bash"), env)
	j.write(env, "A=1\nLD_PRELOAD=/tmp/secretvalue.so\n")
	program(t, filepath.Join(j.work, "tools/git"))
	program(t, filepath.Join(j.work, "tools/mine"))
	program(t, filepath.Join(j.workspace, "bin/sh"))
	if err := os.Symlink("/usr/bin/curl", filepath.Join(j.work, "tools/curl")); err != nil {
		t.Fatal(err)
	}
	j.opened(time.Now(), chainOf("tee"), path)
	j.write(path, j.work+"/tools\nbin\r\n/usr/bin\n")
	j.wait(3)
	want := []string{"bash GITHUB_ENV sets LD_PRELOAD", "tee /api/api/bin replaces sh", "tee /tools replaces git"}
	if got := j.alerts(); !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	for _, name := range []string{env, path} {
		if err := os.Remove(filepath.Join(j.folder, name)); err != nil {
			t.Fatal(err)
		}
	}

	// A later step puts a program into a folder that PATH has already.
	program(t, filepath.Join(j.work, "tools/tar"))
	program(t, filepath.Join(j.home, ".local/bin/sudo"))
	j.write(envFile+"2", "")
	j.wait(5)
	// Nobody is known to have opened this one.
	j.write(envFile+"2", "BASH_ENV=/x\n")
	j.finish()
	want = append(want, ". /tools replaces tar", ". ~/.local/bin replaces sudo", ". GITHUB_ENV sets BASH_ENV")
	slices.Sort(want)
	if got := j.alerts(); !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if md := j.monitor.Report(time.Now()).Markdown(); strings.Contains(md, "secretvalue") || !strings.Contains(md, "Left a setting") {
		t.Errorf("got\n%s", md)
	}
	if len(j.problems) != 0 {
		t.Errorf("got the problems %q", j.problems)
	}
}

func TestReplacedSettings(t *testing.T) {
	j := newSettingsJob(t, false)
	in := func(name string) string { return filepath.Join(j.folder, name) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Tools such as sed write a new file.
	j.write("draft", "LD_AUDIT=/x\n")
	j.write(envFile+"1", "")
	must(os.Rename(in("draft"), in(envFile+"1")))
	j.wait(1)
	must(os.Remove(in(envFile + "1")))
	must(os.Symlink("/etc/passwd", in(envFile+"1")))
	j.wait(2)
	j.write(pathFile+"1", strings.Repeat("x", maxSettings+1))
	j.wait(3)
	// A new folder in the same place.
	must(os.Rename(j.folder, j.folder+"-old"))
	must(os.Mkdir(j.folder, 0o755))
	j.write(envFile+"3", "BASH_ENV=/x\n")
	j.wait(4)
	j.write(envFile+"3", "GIT_SSH=/x\n")
	j.wait(5)
	must(os.RemoveAll(j.folder))
	must(os.Symlink(j.folder+"-old", j.folder))
	j.wait(6)
	want := []string{
		". GITHUB_ENV sets BASH_ENV", ". GITHUB_ENV sets GIT_SSH", ". GITHUB_ENV sets LD_AUDIT",
		". GITHUB_ENV was replaced with something other than a file", ". GITHUB_PATH can't be checked, because it is too large",
		". the runner's folder for GITHUB_ENV was replaced with something else",
	}
	if got := j.alerts(); !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestSettingsInContainer(t *testing.T) {
	j := newSettingsJob(t, true)
	program(t, filepath.Join(j.work, "tools/git"))
	program(t, filepath.Join(j.temp, "_github_home/.local/bin/ssh"))
	j.write(pathFile+"1", "/__w/tools\n/github/home/.local/bin\n/__we\n"+j.work+"/tools\n")
	j.finish()
	if got, want := j.alerts(), []string{". /_temp/_github_home/.local/bin replaces ssh", ". /tools replaces git"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestConfiguredSettings(t *testing.T) {
	j := newSettingsJob(t, false)
	program(t, filepath.Join(j.work, "tools/kubectl"))
	program(t, filepath.Join(j.work, "tools/git"))
	j.write(envFile+"1", "ACME_planted=/tmp/x\nACME_HOME=/opt/x\nBASH_ENV=/x\n")
	j.write(pathFile+"1", j.work+"/tools\n")
	j.wait(3)
	// What the VM brought isn't an alert, but what a step adds later is.
	program(t, filepath.Join(j.home, ".local/bin/kubectl"))
	j.finish()
	want := []string{". /tools replaces git, kubectl", ". GITHUB_ENV sets ACME_*", ". GITHUB_ENV sets BASH_ENV", ". ~/.local/bin replaces kubectl"}
	if got := j.alerts(); !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestCertificateIsSafe(t *testing.T) {
	if got := policy.RiskySettingsOf(nil).Variable("NODE_EXTRA_CA_CERTS", certificateFile); got != "" {
		t.Error("the variable that ci-guard sets itself raises an alert")
	}
}

// Steps often add to a file line by line.
func TestManySettings(t *testing.T) {
	j := newSettingsJob(t, false)
	for range 5000 {
		j.write(envFile+"1", "A=1\n")
	}
	j.write(envFile+"1", "LD_PRELOAD=/x\n")
	j.wait(1)
	j.finish()
	if len(j.problems) != 0 {
		t.Errorf("got the problems %q", j.problems)
	}
	// Neither files nor folders without end can hide something.
	j.write(pathFile+"1", strings.Repeat("/x", maxFolders)+"\n")
	var many strings.Builder
	for i := range maxFolders {
		fmt.Fprintf(&many, "/x%d\n", i)
	}
	j.write(pathFile+"1", many.String())
	for i := range 2 * maxFiles {
		j.write(fmt.Sprint(envFile, "x", i), "")
	}
	j.finish()
	if got := j.alerts(); !slices.Contains(got, ". GITHUB_PATH adds more folders than can be checked") || len(got) != 2 {
		t.Errorf("got %q", got)
	}
	if len(j.problems) != 1 {
		t.Errorf("got the problems %q", j.problems)
	}
}
