package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Wildcards are limited so that any two patterns are either disjoint or one
// contains the other. Intersecting two policies is then always the narrower
// pattern: a hostname may start with "*.", and a path or ref may end with "*".

var hostLabel = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// checkHost validates a hostname pattern. It must already be lower case.
func checkHost(s string) error {
	switch {
	case s == "":
		return errors.New("hostname is empty")
	case strings.Contains(s, "://"):
		return errors.New("write a hostname without a scheme, such as example.com")
	case strings.ContainsAny(s, "/?#@"):
		return errors.New("write a hostname only, without a path or user name")
	case s != strings.ToLower(s):
		return fmt.Errorf("hostnames must be lower case: %s", strings.ToLower(s))
	}
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return errors.New("IP addresses aren't allowed; use a hostname")
	}
	if strings.Contains(s, ":") {
		return errors.New("write a hostname without a port")
	}
	if strings.HasSuffix(s, ".") {
		return errors.New("remove the trailing dot")
	}
	name, wildcard := strings.CutPrefix(s, "*.")
	if strings.Contains(name, "*") {
		return errors.New("a wildcard can only be the first label, such as *.example.com")
	}
	if len(name) > 253 {
		return errors.New("hostname is longer than 253 characters")
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return fmt.Errorf("%q isn't a valid hostname label", l)
		}
	}
	if allDigits(labels[len(labels)-1]) {
		return errors.New("the last part of a hostname can't be a number")
	}
	if len(labels) < 2 {
		if wildcard {
			return fmt.Errorf("*.%s would allow a whole top-level domain", name)
		}
		return errors.New("use a full hostname, such as registry.example.com")
	}
	return nil
}

// HostMatches reports whether a hostname pattern covers host.
func HostMatches(pattern, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
		return len(host) > len(suffix) && strings.HasSuffix(host, suffix)
	}
	return pattern == host
}

// hostCovers reports whether every name pattern b matches is matched by a.
func hostCovers(a, b string) bool {
	if a == b {
		return true
	}
	suffix, ok := strings.CutPrefix(a, "*")
	return ok && strings.HasSuffix(strings.TrimPrefix(b, "*"), suffix) && len(b) > len(suffix)
}

// checkPath validates a path pattern.
func checkPath(s string) error {
	switch {
	case s == "":
		return errors.New("path is empty")
	case !strings.HasPrefix(s, "/"):
		return errors.New("paths must start with /")
	case strings.ContainsAny(s, "?#"):
		return errors.New("paths can't contain a query string or fragment")
	case strings.Contains(s, "%"):
		return errors.New("write paths decoded, without % escapes")
	case strings.Contains(s, `\`):
		return errors.New(`paths can't contain \`)
	case strings.Contains(strings.TrimSuffix(s, "*"), "*"):
		return errors.New("a wildcard can only be the last character of a path")
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return errors.New("paths can't contain spaces or control characters")
		}
	}
	for _, seg := range strings.Split(strings.TrimSuffix(s, "*"), "/") {
		if seg == "." || seg == ".." {
			return errors.New("paths can't contain . or .. segments")
		}
	}
	return nil
}

// Home is the home folder of the user that jobs run as on GitHub's runners.
const Home = "/home/runner"

// maxProgram is a little less than Tetragon can compare.
const maxProgram = 250

// checkProgram validates the path of a program, or a pattern for several.
func checkProgram(s string) error {
	name := strings.TrimSuffix(s, "*")
	switch {
	case s == "":
		return errors.New("path is empty")
	case !strings.HasPrefix(s, "/"):
		return errors.New("write the whole path, such as /usr/bin/git, or begin it with ~/")
	case strings.Contains(name, "*"):
		return errors.New("a wildcard can only be the last character of a path")
	case name == s && strings.HasSuffix(s, "/"):
		return errors.New("add * to cover everything in a folder")
	case len(s) > maxProgram:
		return fmt.Errorf("path is longer than %d characters", maxProgram)
	case !utf8.ValidString(s):
		return errors.New("path isn't valid text")
	}
	for _, r := range s {
		if r < ' ' || r == 0x7f {
			return errors.New("paths can't contain control characters")
		}
	}
	parts := strings.Split(name[1:], "/")
	for i, part := range parts {
		if part == "." || part == ".." || (part == "" && i < len(parts)-1) {
			return errors.New("paths can't contain . or .. or empty parts")
		}
	}
	return nil
}

// PathMatches reports whether a path pattern covers a decoded request path.
func PathMatches(pattern, path string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(path, prefix)
	}
	return pattern == path
}

// pathCovers reports whether every path that pattern b matches is matched by a.
func pathCovers(a, b string) bool {
	if a == b {
		return true
	}
	prefix, ok := strings.CutSuffix(a, "*")
	return ok && strings.HasPrefix(strings.TrimSuffix(b, "*"), prefix)
}

// CleanPath decodes the path of a request once, as rules are written. It
// refuses paths that a server could read in another way than this package does.
func CleanPath(escaped string) (string, error) {
	path, err := url.PathUnescape(escaped)
	switch {
	case err != nil:
		return "", errors.New("the path isn't valid")
	case !strings.HasPrefix(path, "/"):
		return "", errors.New("the path doesn't start with /")
	case strings.Contains(path, `\`):
		return "", errors.New(`the path contains \`)
	case escapeSequence.MatchString(path):
		return "", errors.New("the path is encoded twice")
	}
	for _, r := range path {
		if r < ' ' || r == 0x7f {
			return "", errors.New("the path contains control characters")
		}
	}
	for _, seg := range strings.Split(path, "/") {
		// Some servers ignore what follows a semicolon.
		if name, _, _ := strings.Cut(seg, ";"); name == "." || name == ".." {
			return "", errors.New("the path contains . or .. segments")
		}
	}
	return path, nil
}

var escapeSequence = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

var workflowRef = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+/\.github/workflows/[^@*/]+\.ya?ml@(.+)$`)

// checkWorkflowRef validates a workflow_ref or job_workflow_ref pattern.
func checkWorkflowRef(s string) error {
	m := workflowRef.FindStringSubmatch(s)
	if m == nil {
		return errors.New("must look like owner/repo/.github/workflows/file.yml@refs/heads/main; a wildcard can only be the last character")
	}
	if strings.Contains(strings.TrimSuffix(m[1], "*"), "*") {
		return errors.New("a wildcard can only be the last character")
	}
	return nil
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}
