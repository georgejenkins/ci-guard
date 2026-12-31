package policy

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// RiskySettings are what a step can leave for later ones that changes what they
// run or trust. It raises an alert.
type RiskySettings struct {
	Variables []RiskyVariable `json:"variables,omitempty"`
	// Programs are the names of those that a folder in PATH shouldn't have.
	Programs []string `json:"programs,omitempty"`
}

// RiskyVariable is a variable that a step can set for later ones. With neither
// Words nor SafePaths, any value counts.
type RiskyVariable struct {
	// Name can end with a *, which stands for any text.
	Name string `json:"name"`
	// Words are patterns. The value only counts if one of its words is like one
	// of them.
	Words []string `json:"words,omitempty"`
	// SafePaths are files and folders. The value, which can be a list, only
	// counts if one of its paths is neither one of them nor below one.
	SafePaths []string `json:"safe_paths,omitempty"`
	// Local means that only the repository itself wants this to be reported. Its
	// safe paths then don't count for other entries.
	Local bool `json:"local,omitempty"`
}

// RiskySettingsOf returns what to look for: what ci-guard knows, and what the
// job's policy adds, which is nil if it has none.
func RiskySettingsOf(e *Effective) *RiskySettings {
	r := builtIn().RiskySettings
	if e != nil {
		r = r.with(&e.RiskySettings)
	}
	return &r
}

func (r *RiskySettings) with(o *RiskySettings) RiskySettings {
	out := RiskySettings{Variables: slices.Concat(r.Variables, o.Variables), Programs: slices.Clone(r.Programs)}
	for _, p := range o.Programs {
		if !slices.Contains(out.Programs, p) {
			out.Programs = append(out.Programs, p)
		}
	}
	return out
}

// Variable returns the name to report if a variable has a risky value, or
// nothing. It is as in the list, because a step can put a secret into a name.
func (r *RiskySettings) Variable(name, value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	var limited string
	var safe []string
	for _, v := range r.Variables {
		if !textMatches(v.Name, name) {
			continue
		}
		switch {
		case len(v.Words) > 0:
			if hasWord(value, v.Words) {
				return v.Name
			}
		case len(v.SafePaths) == 0:
			return v.Name
		case v.Local:
			if isOutside(value, v.SafePaths) {
				return v.Name
			}
		default:
			limited, safe = v.Name, append(safe, v.SafePaths...)
		}
	}
	if limited != "" && isOutside(value, safe) {
		return limited
	}
	return ""
}

func hasWord(value string, patterns []string) bool {
	return slices.ContainsFunc(strings.Fields(value), func(w string) bool {
		return slices.ContainsFunc(patterns, func(p string) bool { return textMatches(p, w) })
	})
}

// isOutside reports whether one of the paths in a value isn't safe. An empty one
// is the current folder.
func isOutside(value string, safe []string) bool {
	// The dynamic loader takes both separators.
	return slices.ContainsFunc(strings.Split(strings.ReplaceAll(value, ";", ":"), ":"), func(file string) bool {
		return !slices.ContainsFunc(safe, func(s string) bool { return isBelow(path.Clean(file), s) })
	})
}

// isBelow reports whether a path is a safe one or below it.
func isBelow(file, safe string) bool {
	if rest, ok := strings.CutPrefix(safe, "~"); ok {
		file, safe = inHome(file), rest
	}
	return file == safe || strings.HasPrefix(file, safe+"/")
}

// covers reports whether v has all variables that o has.
func (v *RiskyVariable) covers(o *RiskyVariable) bool {
	start, wildcard := strings.CutSuffix(v.Name, "*")
	return v.Name == o.Name || wildcard && strings.HasPrefix(o.Name, start)
}

func (v *RiskyVariable) describe() string {
	switch {
	case len(v.Words) > 0:
		return "with " + strings.Join(v.Words, ", ")
	case len(v.SafePaths) > 0:
		return "with a path outside " + strings.Join(v.SafePaths, ", ")
	}
	return "any value"
}

const (
	maxRisky     = 100 // variables, and programs, in one policy
	maxRiskyName = 200
)

func (p *parser) riskySettings(n *yaml.Node) *RiskySettings {
	fields, ok := p.mapping(n, "risky_settings", "variables", "programs")
	if !ok {
		return nil
	}
	r := new(RiskySettings)
	if f := fields["variables"]; f != nil {
		if f.Kind != yaml.SequenceNode {
			p.errorf(f, "variables must be a list")
		} else {
			r.Variables = []RiskyVariable{}
			if len(f.Content) > maxRisky {
				p.errorf(f, "variables has more than %d entries", maxRisky)
			}
			for _, item := range f.Content {
				p.riskyVariable(p.resolve(item), r)
			}
		}
	}
	if f := fields["programs"]; f != nil {
		list, items, _ := p.strList(f, "programs")
		if len(list) > maxRisky {
			p.errorf(f, "programs has more than %d entries", maxRisky)
		}
		for i, s := range list {
			if err := checkProgramName(s); err != nil {
				p.errorf(items[i], "%s: %v", s, err)
			}
		}
		r.Programs = list
	}
	return r
}

func (p *parser) riskyVariable(item *yaml.Node, r *RiskySettings) {
	fields, ok := p.mapping(item, "an entry under variables", "name", "words", "safe_paths")
	if !ok {
		return
	}
	var v RiskyVariable
	if f := fields["name"]; f == nil {
		p.errorf(item, "name is missing")
	} else if s, ok := p.str(f, "name"); ok {
		if err := checkVariable(s); err != nil {
			p.errorf(f, "%s: %v", s, err)
		} else if slices.ContainsFunc(r.Variables, func(o RiskyVariable) bool { return o.Name == s }) {
			p.errorf(f, "%s is listed twice under variables; combine the entries", s)
		}
		v.Name = s
	}
	list := func(name string, check func(string) error) []string {
		f := fields[name]
		if f == nil {
			return nil
		}
		list, items, ok := p.strList(f, name)
		if ok && len(list) == 0 {
			p.errorf(f, "%s is empty; leave it out if any value counts", name)
		}
		for i, s := range list {
			if err := check(s); err != nil {
				p.errorf(items[i], "%s: %v", s, err)
			}
		}
		return list
	}
	v.Words = list("words", func(s string) error {
		if s == "" || strings.ContainsAny(s, " \t") {
			return errors.New("write one word, without spaces")
		}
		return checkText(s)
	})
	v.SafePaths = list("safe_paths", checkSafePath)
	if fields["words"] != nil && fields["safe_paths"] != nil {
		p.errorf(item, "use words or safe_paths, not both")
	}
	if p.known != nil && (v.Words != nil || v.SafePaths != nil) && slices.ContainsFunc(p.known.Variables, func(k RiskyVariable) bool {
		return k.covers(&v) && k.Words == nil && k.SafePaths == nil
	}) {
		p.warnf(item, "ci-guard reports %s with any value, so this changes nothing; if it is normal for your builds, add it to expected_alerts", v.Name)
	}
	r.Variables = append(r.Variables, v)
}

func checkVariable(s string) error {
	switch {
	case s == "":
		return errors.New("name is empty")
	case strings.Contains(strings.TrimSuffix(s, "*"), "*"):
		return errors.New("a wildcard can only be the last character, such as ACME_*")
	case s == "*":
		return errors.New("this would cover every variable")
	case strings.ContainsAny(s, "= \t"):
		return errors.New("write only the variable's name")
	case len(s) > maxRiskyName:
		return fmt.Errorf("name is longer than %d characters", maxRiskyName)
	}
	return checkText(s)
}

func checkProgramName(s string) error {
	switch {
	case s == "" || s == "." || s == ".." || strings.ContainsAny(s, "/*"):
		return errors.New("write only the program's name, such as kubectl")
	case len(s) > maxRiskyName:
		return fmt.Errorf("name is longer than %d characters", maxRiskyName)
	}
	return checkText(s)
}

func checkSafePath(s string) error {
	rest := strings.TrimPrefix(s, "~")
	switch {
	case !strings.HasPrefix(rest, "/"):
		return errors.New("write a whole path, or begin it with ~/ for a home folder")
	case strings.Contains(s, "*"):
		return errors.New("wildcards aren't needed, because everything below a folder counts too")
	case rest == "/" || path.Clean(rest) != rest:
		return errors.New("write the path of a file or a folder, without . or .. or a / at the end")
	case len(s) > maxProgram:
		return fmt.Errorf("path is longer than %d characters", maxProgram)
	}
	return checkText(s)
}

// mergeRisky adds what a repository wants to be reported. refused lists the
// paths that it can't call safe, because the variable is known already.
func mergeRisky(central, local *RiskySettings) (merged RiskySettings, refused []string) {
	if local == nil {
		return *central, nil
	}
	known := builtIn().RiskySettings.with(central)
	add := RiskySettings{Programs: local.Programs}
	for _, v := range local.Variables {
		v.Local = true
		limited := false
		var safe []string
		for _, k := range known.Variables {
			if k.covers(&v) && len(k.Words) == 0 {
				limited, safe = true, append(safe, k.SafePaths...)
			}
		}
		n := len(refused)
		for _, s := range v.SafePaths {
			if limited && !slices.ContainsFunc(safe, func(k string) bool { return s == k || strings.HasPrefix(s, k+"/") }) {
				refused = append(refused, fmt.Sprintf("risky_settings: %s: safe_paths: %s, because only the platform team can say that it is safe", v.Name, s))
			}
		}
		if len(refused) == n {
			add.Variables = append(add.Variables, v)
		}
	}
	return central.with(&add), refused
}
