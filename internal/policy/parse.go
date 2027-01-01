package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/publicsuffix"
)

// MaxFileSize is the largest policy file accepted.
const MaxFileSize = 256 << 10

// Problem is an error or warning at a place in a policy file.
type Problem struct {
	Line    int
	Column  int
	Warning bool
	Message string
}

func (p Problem) String() string {
	level := "error"
	if p.Warning {
		level = "warning"
	}
	if p.Line == 0 {
		return level + ": " + p.Message
	}
	return fmt.Sprintf("%d:%d: %s: %s", p.Line, p.Column, level, p.Message)
}

// HasErrors reports whether any problem makes the file invalid.
func HasErrors(problems []Problem) bool {
	return slices.ContainsFunc(problems, func(p Problem) bool { return !p.Warning })
}

// Parse reads and validates a policy file. It reports every problem it finds,
// in file order. The policy is nil if any of them is an error.
func Parse(data []byte, kind Kind) (*Policy, []Problem) {
	p := &parser{kind: kind, known: &builtIn().RiskySettings}
	var pol *Policy
	if root := p.document(data); root != nil {
		pol = p.policy(root)
	}
	return checked(p, pol)
}

// checked returns v and p's problems in file order. v is nil if any of them is
// an error.
func checked[T any](p *parser, v *T) (*T, []Problem) {
	slices.SortStableFunc(p.problems, func(a, b Problem) int {
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return a.Column - b.Column
	})
	if HasErrors(p.problems) {
		return nil, p.problems
	}
	return v, p.problems
}

type parser struct {
	kind     Kind
	known    *RiskySettings // that ci-guard knows, or nil in its own file
	problems []Problem
}

func (p *parser) errorf(n *yaml.Node, format string, args ...any) {
	p.add(n, false, format, args...)
}

func (p *parser) warnf(n *yaml.Node, format string, args ...any) {
	p.add(n, true, format, args...)
}

func (p *parser) add(n *yaml.Node, warning bool, format string, args ...any) {
	pr := Problem{Warning: warning, Message: fmt.Sprintf(format, args...)}
	if n != nil {
		pr.Line, pr.Column = n.Line, n.Column
	}
	p.problems = append(p.problems, pr)
}

// document returns the file's top node, or nil after reporting a problem.
func (p *parser) document(data []byte) *yaml.Node {
	if len(data) > MaxFileSize {
		p.errorf(nil, "file is larger than %d KiB", MaxFileSize>>10)
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			p.errorf(nil, "file is empty; it needs at least version: 1")
		} else {
			p.errorf(nil, "%s", strings.TrimPrefix(err.Error(), "yaml: "))
		}
		return nil
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		p.errorf(nil, "file must contain a single YAML document")
		return nil
	}
	if len(doc.Content) != 1 {
		p.errorf(nil, "file is empty; it needs at least version: 1")
		return nil
	}
	return doc.Content[0]
}

// ruleFields are the fields of a policy that say what jobs may do.
var ruleFields = []string{"mode", "dns", "https", "tetragon", "programs", "privileges", "build_proxy", "kill_on",
	"credentials", "risky_settings", "expected_alerts", "tls_visibility"}

func (p *parser) policy(root *yaml.Node) *Policy {
	pol := &Policy{}
	fields, ok := p.mapping(root, "the policy", slices.Concat([]string{"version", "match"}, ruleFields, []string{"jobs"})...)
	if !ok {
		return pol
	}

	if p.version(root, fields["version"]) {
		pol.Version = 1
	}

	switch n := fields["match"]; {
	case n == nil && p.kind == Central:
		p.errorf(root, "match is missing; a central policy must say which jobs it covers")
	case n != nil && p.kind != Central:
		p.errorf(n, "match is only allowed in a central policy")
	case n != nil:
		pol.Match = p.match(n)
	}

	if fields["mode"] == nil {
		unless := ""
		if p.kind == Local {
			unless = ", unless the platform team's policy says something else"
		}
		p.warnf(root, "mode is missing, so this policy uses enforce%s", unless)
	}
	p.rules(fields, pol)

	if n := fields["jobs"]; n != nil && p.kind != Local {
		p.errorf(n, "jobs is only allowed in a repository's own policy; a central policy can name jobs under match")
	} else if n != nil {
		pol.Jobs = p.jobs(n)
	}
	return pol
}

// rules reads the fields in ruleFields.
func (p *parser) rules(fields map[string]*yaml.Node, pol *Policy) {
	if n := fields["mode"]; n != nil {
		if s, ok := p.enum(n, "mode", string(ModeMonitor), string(ModeEnforce)); ok {
			m := Mode(s)
			pol.Mode = &m
		}
	}

	var httpsHosts []string
	if n := fields["https"]; n != nil {
		pol.HTTPS = p.https(n)
		if pol.HTTPS != nil {
			for _, r := range *pol.HTTPS {
				httpsHosts = append(httpsHosts, r.Host)
			}
		}
	}
	if n := fields["dns"]; n != nil {
		pol.DNS = p.dns(n, httpsHosts)
	}
	if n := fields["tetragon"]; n != nil {
		pol.Tetragon = p.enumList(n, "tetragon", TetragonPolicies)
	}
	if n := fields["privileges"]; n != nil {
		pol.Privileges = p.privileges(n)
	}
	if n := fields["programs"]; n != nil {
		pol.Programs = p.programs(n)
		// A local file can leave the rest to the central one.
		if pr := pol.Privileges; pol.Programs != nil && p.kind != Local && (pr == nil || !isOff(pr.UserNamespaces)) {
			p.warnf(n, "in a user namespace, a step can put any program at an allowed path; if no step needs one, add user_namespaces: false under privileges")
		}
	}
	if n := fields["build_proxy"]; n != nil {
		pol.BuildProxy = p.boolean(n, "build_proxy")
	}
	if n := fields["kill_on"]; n != nil {
		pol.KillOn = p.enumList(n, "kill_on", Alerts)
	}
	if n := fields["credentials"]; n != nil {
		pol.Credentials = p.credentials(n)
	}
	if n := fields["risky_settings"]; n != nil {
		pol.RiskySettings = p.riskySettings(n)
	}
	if n := fields["expected_alerts"]; n != nil {
		pol.ExpectedAlerts = p.expectedAlerts(n)
	}
	if n := fields["tls_visibility"]; n != nil {
		pol.TLSVisibility = p.visibility(n)
	}
}

func (p *parser) version(root, n *yaml.Node) bool {
	if n == nil {
		p.errorf(root, "version is missing; add version: 1")
	} else if n.Kind != yaml.ScalarNode || n.Tag != "!!int" || n.Value != "1" {
		p.errorf(n, "version must be 1")
	} else {
		return true
	}
	return false
}

var eventName = regexp.MustCompile(`^[a-z][a-z_]*$`)

func (p *parser) match(n *yaml.Node) *Match {
	fields, ok := p.mapping(n, "match", "repository_id", "workflow_ref", "job_workflow_ref", "event_name", "job")
	if !ok {
		return nil
	}
	m := &Match{}
	if len(fields) == 0 {
		p.errorf(n, "match is empty and would cover every job")
	}
	if f := fields["repository_id"]; f != nil {
		// GitHub sends this claim as a string, and an unquoted number could be
		// read as something else, such as 0123 or 1_000.
		if s, ok := p.str(f, "repository_id"); ok {
			if !allDigits(s) {
				p.errorf(f, "repository_id must be the repository's numeric ID, not its name")
			}
			m.RepositoryID = s
		}
	}
	for name, dst := range map[string]*string{"workflow_ref": &m.WorkflowRef, "job_workflow_ref": &m.JobWorkflowRef} {
		if f := fields[name]; f != nil {
			if s, ok := p.str(f, name); ok {
				if err := checkWorkflowRef(s); err != nil {
					p.errorf(f, "%s %v", name, err)
				}
				*dst = s
			}
		}
	}
	if f := fields["event_name"]; f != nil {
		names, items, ok := p.strList(f, "event_name")
		if ok && len(names) == 0 {
			p.errorf(f, "event_name is empty, so the policy would never match")
		}
		for i, s := range names {
			if !eventName.MatchString(s) {
				p.errorf(items[i], "%q isn't a GitHub event name", s)
			}
		}
		m.EventName = names
	}
	if f := fields["job"]; f != nil {
		ids, items, ok := p.strList(f, "job")
		if ok && len(ids) == 0 {
			p.errorf(f, "job is empty, so the policy would never match")
		}
		for i, s := range ids {
			if !IsJobID(s) {
				p.errorf(items[i], "%q isn't the ID of a job", s)
			}
		}
		if fields["workflow_ref"] == nil && fields["job_workflow_ref"] == nil {
			p.warnf(f, "add workflow_ref: any workflow can have a job with this ID")
		}
		m.Job = ids
	}
	if fields["repository_id"] == nil && len(fields) > 0 {
		p.warnf(n, "add repository_id: a repository's name can be reused after it is renamed or deleted, but its ID can't")
	}
	return m
}

// sharedDomains are places where anyone can create a hostname, so a wildcard
// allows sending data to an attacker. The public suffix list has many more, but
// not these, or not the domains above them.
var sharedDomains = []string{
	"amazonaws.com", "azureedge.net", "azurewebsites.net", "cloudapp.azure.com", "cloudflarestorage.com",
	"cloudfront.net", "core.windows.net", "fastly.net", "firebaseio.com", "github.io", "githubusercontent.com",
	"googleapis.com", "herokuapp.com", "netlify.app", "ngrok.io", "ngrok-free.app", "on.aws", "pages.dev", "r2.dev",
	"run.app", "s3.amazonaws.com", "trycloudflare.com", "vercel.app", "web.app", "workers.dev",
}

// sharedDomain returns the domain below which anyone can create one of the names
// that *.base covers, or nothing if none is known.
func sharedDomain(base string) string {
	for _, d := range sharedDomains {
		if base == d || strings.HasSuffix(base, "."+d) || strings.HasSuffix(d, "."+base) {
			return d
		}
	}
	// The list answers with the last label for a domain that it doesn't have.
	if suffix, _ := publicsuffix.PublicSuffix(base); suffix == base {
		return base
	}
	return ""
}

func (p *parser) host(n *yaml.Node, s string) bool {
	if err := checkHost(s); err != nil {
		p.errorf(n, "%s: %v", s, err)
		return false
	}
	if base, ok := strings.CutPrefix(s, "*."); ok {
		if d := sharedDomain(base); d != "" {
			p.warnf(n, "%s: anyone can create names under %s, so a build could send data to an attacker", s, d)
		}
	}
	return true
}

func (p *parser) dns(n *yaml.Node, httpsHosts []string) *[]string {
	hosts, items, ok := p.strList(n, "dns")
	if !ok {
		return nil
	}
	for i, h := range hosts {
		if !p.host(items[i], h) {
			continue
		}
		if slices.Index(hosts, h) < i {
			p.warnf(items[i], "%s is listed twice", h)
		}
		if slices.Contains(limitedHosts, h) && !coversAny(httpsHosts, h) {
			p.warnf(items[i], "%s can always be read, and this line adds nothing; to allow more requests, list it under https", h)
		}
		for _, hh := range httpsHosts {
			if hostCovers(hh, h) {
				p.warnf(items[i], "%s is already covered by %s under https, and those limits apply", h, hh)
				break
			}
		}
	}
	return &hosts
}

var methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"}

func (p *parser) https(n *yaml.Node) *[]HTTPSRule {
	if n.Kind != yaml.SequenceNode {
		p.errorf(n, "https must be a list")
		return nil
	}
	rules := []HTTPSRule{}
	for _, item := range n.Content {
		item = p.resolve(item)
		fields, ok := p.mapping(item, "an https entry", "host", "methods", "paths")
		if !ok {
			continue
		}
		var r HTTPSRule
		if f := fields["host"]; f == nil {
			p.errorf(item, "host is missing")
		} else if s, ok := p.str(f, "host"); ok && p.host(f, s) {
			if slices.ContainsFunc(rules, func(o HTTPSRule) bool { return o.Host == s }) {
				p.errorf(f, "%s is listed twice under https; combine the entries", s)
			}
			r.Host = s
		}
		if f := fields["methods"]; f != nil {
			list, items, ok := p.strList(f, "methods")
			for i, m := range list {
				if !slices.Contains(methods, m) {
					if slices.Contains(methods, strings.ToUpper(m)) {
						p.errorf(items[i], "methods must be upper case: %s", strings.ToUpper(m))
					} else {
						p.errorf(items[i], "%q isn't a supported HTTP method", m)
					}
				}
			}
			if ok {
				r.Methods = &list
			}
		}
		if f := fields["paths"]; f != nil {
			list, items, ok := p.strList(f, "paths")
			for i, s := range list {
				if err := checkPath(s); err != nil {
					p.errorf(items[i], "%s: %v", s, err)
				}
			}
			if ok {
				r.Paths = &list
			}
		}
		if r.Host != "" && allowsGraphQL(r) {
			p.warnf(item, "this allows POST /graphql, which can reach every repository the token can; path rules can't limit it")
		}
		rules = append(rules, r)
	}
	return &rules
}

func allowsGraphQL(r HTTPSRule) bool {
	return HostMatches(r.Host, "api.github.com") &&
		(r.Methods == nil || slices.Contains(*r.Methods, "POST")) &&
		(r.Paths == nil || slices.ContainsFunc(*r.Paths, func(s string) bool { return PathMatches(s, "/graphql") }))
}

func (p *parser) privileges(n *yaml.Node) *Privileges {
	fields, ok := p.mapping(n, "privileges", "sudo", "docker", "user_namespaces", "rare_kernel_features")
	if !ok {
		return nil
	}
	pr := &Privileges{}
	if f := fields["sudo"]; f != nil {
		pr.Sudo = p.boolean(f, "sudo")
	}
	if f := fields["docker"]; f != nil {
		if s, ok := p.enum(f, "docker", string(DockerNone), string(DockerBuild), string(DockerRestricted), string(DockerFull)); ok {
			d := DockerAccess(s)
			pr.Docker = &d
		}
	}
	if f := fields["user_namespaces"]; f != nil {
		pr.UserNamespaces = p.boolean(f, "user_namespaces")
	}
	if f := fields["rare_kernel_features"]; f != nil {
		pr.RareKernelFeatures = p.boolean(f, "rare_kernel_features")
	}
	if (pr.Sudo != nil && *pr.Sudo) || (pr.Docker != nil && *pr.Docker == DockerFull) {
		p.warnf(n, "steps can become root, so on a default hosted runner they could remove the network rules")
	}
	return pr
}

// openFolders are those in which steps can make programs on GitHub's runners,
// even without sudo. The rest of /usr and /opt is read-only in enforce mode.
var openFolders = []string{Home, "/tmp", "/var/tmp", "/dev/shm", "/run/user", "/run/lock", "/mnt",
	"/opt/hostedtoolcache", "/opt/pipx", "/opt/pipx_bin", "/usr/share/dotnet", "/usr/share/miniconda", "/usr/share/swift",
	"/usr/local/share/vcpkg", "/usr/local/lib/android", "/usr/local/.ghcup"}

func (p *parser) programs(n *yaml.Node) *Programs {
	fields, ok := p.mapping(n, "programs", "allow", "deny")
	if !ok {
		return nil
	}
	list := func(name string, use func(n *yaml.Node, pattern string)) *[]string {
		f := fields[name]
		if f == nil {
			return nil
		}
		paths, items, ok := p.strList(f, "programs."+name)
		if !ok {
			return nil
		}
		for i, s := range paths {
			if rest, ok := strings.CutPrefix(s, "~/"); ok {
				paths[i] = Home + "/" + rest
			}
			if err := checkProgram(paths[i]); err != nil {
				p.errorf(items[i], "%s: %v", s, err)
			} else if slices.Index(paths, paths[i]) < i {
				p.warnf(items[i], "%s is listed twice", s)
			} else {
				use(items[i], paths[i])
			}
		}
		return &paths
	}
	if len(fields) == 0 {
		p.errorf(n, "programs has neither allow nor deny")
	}
	out := new(Programs)
	out.Allow = list("allow", func(n *yaml.Node, pattern string) {
		folder, wildcard := strings.CutSuffix(pattern, "*")
		for _, open := range openFolders {
			if below := strings.HasPrefix(folder, open+"/"); below || (wildcard && strings.HasPrefix(open+"/", folder)) {
				what := pattern + " is in " + open
				if !below {
					what = pattern + " covers " + open
				}
				p.warnf(n, "%s, where steps can put programs of their own", what)
				break
			}
		}
	})
	if deny := list("deny", func(*yaml.Node, string) {}); deny != nil {
		out.Deny = *deny
	}
	if out.Allow == nil && len(out.Deny) > 0 && p.kind != Local {
		p.warnf(n, "without programs.allow, a step can run a copy of a denied program")
	}
	return out
}

// mapping checks that n is a mapping with only the allowed keys, each at most
// once, and returns the values by key.
func (p *parser) mapping(n *yaml.Node, what string, allowed ...string) (map[string]*yaml.Node, bool) {
	n = p.resolve(n)
	if n.Kind != yaml.MappingNode {
		p.errorf(n, "%s must be a set of fields", what)
		return nil, false
	}
	fields := make(map[string]*yaml.Node)
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], p.resolve(n.Content[i+1])
		switch {
		case !slices.Contains(allowed, key.Value):
			p.errorf(key, "unknown field %q; allowed here: %s", key.Value, strings.Join(allowed, ", "))
		case fields[key.Value] != nil:
			p.errorf(key, "%s is set twice", key.Value)
		case value.Kind == yaml.ScalarNode && value.Tag == "!!null":
			// "dns:" with nothing after it could mean "no change" or "allow
			// nothing", so make the author choose.
			p.errorf(key, "%s has no value; remove the line, or use [] for an empty list", key.Value)
			fields[key.Value] = nil
		default:
			fields[key.Value] = value
		}
	}
	for k, v := range fields {
		if v == nil {
			delete(fields, k)
		}
	}
	return fields, true
}

// resolve rejects YAML aliases, which make it hard to see what a policy allows.
func (p *parser) resolve(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		p.errorf(n, "YAML aliases aren't allowed; write the value out")
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Line: n.Line, Column: n.Column}
	}
	return n
}

func (p *parser) str(n *yaml.Node, what string) (string, bool) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		p.errorf(n, "%s must be text; put it in quotes", what)
		return "", false
	}
	return n.Value, true
}

func (p *parser) boolean(n *yaml.Node, what string) *bool {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!bool" {
		p.errorf(n, "%s must be true or false", what)
		return nil
	}
	b := strings.EqualFold(n.Value, "true")
	return &b
}

func (p *parser) enum(n *yaml.Node, what string, allowed ...string) (string, bool) {
	if n.Kind != yaml.ScalarNode || !slices.Contains(allowed, n.Value) {
		p.errorf(n, "%s must be one of: %s", what, strings.Join(allowed, ", "))
		return "", false
	}
	return n.Value, true
}

// strList returns a list's values and their nodes. Items that aren't text are
// reported and left out of both.
func (p *parser) strList(n *yaml.Node, what string) ([]string, []*yaml.Node, bool) {
	if n.Kind != yaml.SequenceNode {
		p.errorf(n, "%s must be a list, such as [a, b]", what)
		return nil, nil, false
	}
	values, items := []string{}, []*yaml.Node{}
	for _, item := range n.Content {
		if s, ok := p.str(p.resolve(item), "each "+what+" entry"); ok {
			values = append(values, s)
			items = append(items, item)
		}
	}
	return values, items, true
}

func (p *parser) enumList(n *yaml.Node, what string, allowed []string) *[]string {
	list, items, ok := p.strList(n, what)
	if !ok {
		return nil
	}
	for i, s := range list {
		if !slices.Contains(allowed, s) {
			p.errorf(items[i], "unknown %s entry %q; allowed: %s", what, s, strings.Join(allowed, ", "))
		} else if slices.Index(list, s) < i {
			p.warnf(items[i], "%s is listed twice", s)
		}
	}
	return &list
}

// Invalid describes the first few errors in a file.
func Invalid(name string, problems []Problem) error {
	const most = 5
	var list []string
	for _, p := range problems {
		if !p.Warning {
			list = append(list, p.String())
		}
	}
	if more := len(list) - most; more > 0 {
		list = append(list[:most], fmt.Sprintf("and %d more", more))
	}
	return fmt.Errorf("%s isn't valid: %s", name, strings.Join(list, "; "))
}
