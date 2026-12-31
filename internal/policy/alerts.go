package policy

import (
	_ "embed"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Credential is a file that holds a secret. A program that reads it raises an
// alert, unless one of Programs covers it. A program can have any name, so this
// only finds those that don't pretend.
type Credential struct {
	// File is a whole path, or begins with ~/ for any home folder or with */ for
	// any folder.
	File     string   `json:"file"`
	Programs []string `json:"programs,omitempty"`
	// Local means that only the repository itself wants this file watched. Its
	// programs then don't count for files that another entry has too.
	Local bool `json:"local,omitempty"`
}

// ExpectedAlert is an alert that is normal for a job. It has a program, a
// detail or both.
type ExpectedAlert struct {
	Alert   string `json:"alert"`
	Program string `json:"program,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Reason  string `json:"reason"`
}

//go:embed defaults.yml
var defaults []byte

// builtIn are the settings that come with ci-guard.
var builtIn = sync.OnceValue(func() *Settings {
	s, problems := parseSettings(&parser{kind: Central}, defaults)
	if len(problems) > 0 {
		panic(Invalid("defaults.yml", problems))
	}
	return s
})

// CredentialFiles returns the files to watch: those that ci-guard knows, and
// those of the job's policy, which is nil if it has none.
func CredentialFiles(e *Effective) []Credential {
	list := slices.Clone(builtIn().Credentials)
	if e != nil {
		list = append(list, e.Credentials...)
	}
	return list
}

// Ending returns how the path of every file ends that c covers.
func (c *Credential) Ending() string { return strings.TrimLeft(c.File, "*~") }

func (c *Credential) covers(file string) bool {
	switch rest := c.Ending(); {
	case strings.HasPrefix(c.File, "*"):
		return strings.HasSuffix(file, rest)
	case strings.HasPrefix(c.File, "~"):
		return inHome(file) == rest
	}
	return file == c.File
}

// MayRead reports whether a program can read a file without an alert. watched
// is false if no entry covers the file.
func MayRead(list []Credential, file, program string) (may, watched bool) {
	for _, local := range []bool{false, true} {
		for _, c := range list {
			if c.Local == local && c.covers(file) {
				watched = true
				may = may || slices.ContainsFunc(c.Programs, func(p string) bool { return programMatches(p, program) })
			}
		}
		if watched {
			break
		}
	}
	return may, watched
}

// Expected returns the reason why an alert is normal for the job, or nothing if
// it isn't. program is empty if it isn't known.
func (e *Effective) Expected(alert, program, detail string) string {
	if e == nil {
		return ""
	}
	for _, x := range e.ExpectedAlerts {
		if x.Alert == alert && (x.Program == "" || programMatches(x.Program, program)) && (x.Detail == "" || textMatches(x.Detail, detail)) {
			return x.Reason
		}
	}
	return ""
}

// HighConfidence reports whether builds have hardly any good reason for what an
// alert is about.
func HighConfidence(alert string) bool {
	switch alert {
	case AlertRunnerMemory, AlertKernelModule, AlertEBPF, AlertTampering, AlertRootGained:
		return true
	}
	return false
}

// canExpect reports whether an alert may be expected.
func canExpect(alert string) bool { return !HighConfidence(alert) && alert != AlertActionChanged }

var home = regexp.MustCompile(`^(?:/root|/home/[^/]+|/github/home)(/.*)$`)

// inHome returns the part of a path after the home folder that it is in, or
// nothing.
func inHome(file string) string {
	if m := home.FindStringSubmatch(file); m != nil {
		return m[1]
	}
	return ""
}

// programMatches reports whether a pattern covers a program. One without a slash
// is for its name, and any other for its path.
func programMatches(pattern, program string) bool {
	if program == "" {
		return false
	}
	program = path.Clean(program)
	if !strings.Contains(pattern, "/") {
		return textMatches(pattern, path.Base(program))
	}
	if rest, ok := strings.CutPrefix(pattern, "~"); ok {
		return textMatches(rest, inHome(program))
	}
	return textMatches(pattern, program)
}

// textMatches reports whether a pattern covers a text. A * stands for any text.
func textMatches(pattern, s string) bool {
	start, rest, wildcard := strings.Cut(pattern, "*")
	if !wildcard {
		return pattern == s
	}
	s, ok := strings.CutPrefix(s, start)
	for ok {
		part, next, more := strings.Cut(rest, "*")
		if !more {
			return strings.HasSuffix(s, part)
		}
		_, s, ok = strings.Cut(s, part)
		rest = next
	}
	return false
}

// maxCredential is a little less than Tetragon can compare.
const maxCredential = 120

// maxCredentials is how many files one policy can add.
const maxCredentials = 100

func checkCredentialFile(s string) error {
	name := s
	for _, start := range []string{"*/", "~/", "/"} {
		if rest, ok := strings.CutPrefix(s, start); ok {
			name = rest
			break
		}
	}
	switch {
	case s == "":
		return errors.New("file is empty")
	case name == s:
		return errors.New("write a whole path, or begin it with ~/ for a home folder or with */ for any folder")
	case strings.Contains(name, "*"):
		return errors.New("a wildcard can only be the first folder, such as */.config/tool/token")
	case len(s) > maxCredential:
		return fmt.Errorf("path is longer than %d characters", maxCredential)
	}
	if err := checkText(s); err != nil {
		return err
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return errors.New("write the path of a file, without . or .. or empty parts")
		}
	}
	return nil
}

// checkProgramPattern validates what programMatches takes.
func checkProgramPattern(s string) error {
	switch {
	case s == "":
		return errors.New("program is empty")
	case strings.Contains(s, "/") && !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "~/") && !strings.HasPrefix(s, "*"):
		return errors.New("write a name, such as node, or a whole path, such as /opt/tools/node")
	case len(s) > maxProgram:
		return fmt.Errorf("program is longer than %d characters", maxProgram)
	}
	return checkText(s)
}

func checkText(s string) error {
	if !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return errors.New("this can't contain control characters")
	}
	return nil
}

func (p *parser) credentials(n *yaml.Node) *[]Credential {
	if n.Kind != yaml.SequenceNode {
		p.errorf(n, "credentials must be a list")
		return nil
	}
	if len(n.Content) > maxCredentials {
		p.errorf(n, "credentials has more than %d entries", maxCredentials)
	}
	out := []Credential{}
	for _, item := range n.Content {
		item = p.resolve(item)
		fields, ok := p.mapping(item, "an entry under credentials", "file", "programs")
		if !ok {
			continue
		}
		var c Credential
		if f := fields["file"]; f == nil {
			p.errorf(item, "file is missing")
		} else if s, ok := p.str(f, "file"); ok {
			if err := checkCredentialFile(s); err != nil {
				p.errorf(f, "%s: %v", s, err)
			} else if slices.ContainsFunc(out, func(o Credential) bool { return o.File == s }) {
				p.errorf(f, "%s is listed twice under credentials; combine the entries", s)
			}
			c.File = s
		}
		if f := fields["programs"]; f != nil {
			list, items, _ := p.strList(f, "programs")
			for i, s := range list {
				if err := checkProgramPattern(s); err != nil {
					p.errorf(items[i], "%s: %v", s, err)
				} else if s == "*" {
					p.warnf(items[i], "every program can read %s now, so it never raises an alert", c.File)
				}
			}
			c.Programs = list
		}
		out = append(out, c)
	}
	return &out
}

func (p *parser) expectedAlerts(n *yaml.Node) *[]ExpectedAlert {
	if n.Kind != yaml.SequenceNode {
		p.errorf(n, "expected_alerts must be a list")
		return nil
	}
	out := []ExpectedAlert{}
	for _, item := range n.Content {
		item = p.resolve(item)
		fields, ok := p.mapping(item, "an entry under expected_alerts", "alert", "program", "detail", "reason")
		if !ok {
			continue
		}
		var x ExpectedAlert
		if f := fields["alert"]; f == nil {
			p.errorf(item, "alert is missing")
		} else if s, ok := p.enum(f, "alert", Alerts...); ok {
			if !canExpect(s) {
				p.errorf(f, "%s can't be expected, because no build should raise it", s)
			}
			x.Alert = s
		}
		text := func(name string, dst *string, check func(string) error) {
			f := fields[name]
			if f == nil {
				return
			}
			if s, ok := p.str(f, name); ok {
				if err := check(s); err != nil {
					p.errorf(f, "%s: %v", s, err)
				}
				*dst = s
			}
		}
		filled := func(s string) error {
			if strings.TrimSpace(s) == "" {
				return errors.New("this is empty")
			}
			return checkText(s)
		}
		text("program", &x.Program, checkProgramPattern)
		text("detail", &x.Detail, filled)
		text("reason", &x.Reason, filled)
		switch unlimited := func(s string) bool { return strings.Trim(s, "*") == "" }; {
		case fields["program"] == nil && fields["detail"] == nil:
			p.errorf(item, "add a program or a detail; this would cover every such alert")
		case fields["program"] != nil && (x.Alert == AlertNewDestination || x.Alert == AlertNewProgram):
			p.errorf(fields["program"], "for %s, use detail, which is the destination or the program that is new", x.Alert)
		case unlimited(x.Program) && unlimited(x.Detail):
			p.warnf(item, "this covers every %s alert", x.Alert)
		}
		if fields["reason"] == nil {
			p.errorf(item, "reason is missing; the job summary shows it")
		}
		out = append(out, x)
	}
	if p.kind == Local && len(out) > 0 {
		p.warnf(n, "this has no effect where the platform team has a policy, because then only that can expect alerts")
	}
	return &out
}

// mergeCredentials adds the files that a repository wants watched. refused lists
// the programs that it can't allow, because the file is watched already.
func mergeCredentials(central []Credential, local *[]Credential) (merged []Credential, refused []string) {
	if local == nil {
		return central, nil
	}
	merged = slices.Clone(central)
	known := append(slices.Clone(builtIn().Credentials), central...)
	for _, c := range *local {
		c.Local = true
		merged = append(merged, c)
		var programs []string
		covered := false
		for _, k := range known {
			if k.coversAll(&c) {
				covered = true
				programs = append(programs, k.Programs...)
			}
		}
		for _, p := range c.Programs {
			if covered && !slices.Contains(programs, p) {
				refused = append(refused, fmt.Sprintf("credentials: %s: programs: %s, because only the platform team can allow a program to read it", c.File, p))
			}
		}
	}
	return merged, refused
}

// coversAll reports whether c covers every file that o does.
func (c *Credential) coversAll(o *Credential) bool {
	if strings.HasPrefix(c.File, "~") && strings.HasPrefix(o.File, "/") {
		return inHome(o.File) == c.Ending()
	}
	return c.File == o.File || strings.HasPrefix(c.File, "*") && strings.HasSuffix(o.Ending(), c.Ending())
}
