package policy

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func central(t *testing.T, text string) Effective {
	t.Helper()
	p, problems := Parse([]byte("version: 1\nmatch: {repository_id: \"1\"}\n"+text), Central)
	if p == nil {
		t.Fatal(problems)
	}
	return Resolve(p).WithRepository("example-org/api")
}

func local(t *testing.T, text string) *Policy {
	t.Helper()
	p, problems := Parse([]byte("version: 1\n"+text), Local)
	if p == nil {
		t.Fatal(problems)
	}
	return p
}

func TestMerge(t *testing.T) {
	const base = `
mode: monitor
dns: [registry.npmjs.org, "*.example.com"]
https:
  - {host: api.example.com, methods: [GET, POST], paths: ["/v1/*"]}
tetragon: [proxy-only-egress]
privileges: {sudo: true, docker: restricted}
kill_on: [ebpf-load]
build_proxy: true
`
	tests := []struct {
		name, local string
		allowed     []string // host method path
		denied      []string
		check       func(Effective) bool
		notApplied  []string
	}{
		{
			name: "a file with nothing changes nothing", local: "",
			allowed: []string{"registry.npmjs.org PUT /x", "www.example.com GET /", "api.example.com POST /v1/a", "example.com:no"},
			denied:  []string{"api.example.com POST /v2", "example.com GET /"},
			check: func(e Effective) bool {
				return e.Mode == ModeMonitor && e.Sudo && e.Docker == DockerRestricted && e.BuildProxy
			},
		},
		{
			name: "tighten everything", local: "mode: enforce\ntetragon: [protect-secrets]\nkill_on: [raw-socket]\nbuild_proxy: false\nprivileges: {sudo: false, docker: build}",
			check: func(e Effective) bool {
				return e.Mode == ModeEnforce && !e.Sudo && e.Docker == DockerBuild && !e.BuildProxy &&
					slices.Equal(e.Tetragon, []string{"proxy-only-egress", "protect-secrets"}) && slices.Equal(e.KillOn, []string{"ebpf-load", "raw-socket"})
			},
		},
		{
			name: "add names", local: "dns: [registry.npmjs.org, evil.example, \"*.example.net\"]",
			allowed:    []string{"registry.npmjs.org GET /", "api.example.com GET /v1/a"},
			denied:     []string{"evil.example GET /", "a.example.net GET /", "www.example.com GET /"},
			notApplied: []string{"dns: evil.example, because", "dns: *.example.net, because"},
		},
		{
			name: "narrow a wildcard", local: "dns: [\"*.eu.example.com\", www.example.com]",
			allowed: []string{"a.eu.example.com GET /", "www.example.com GET /"},
			denied:  []string{"b.example.com GET /", "registry.npmjs.org GET /"},
		},
		{
			name: "widen a wildcard", local: "dns: [\"*.npmjs.org\"]",
			allowed:    []string{"registry.npmjs.org GET /"},
			denied:     []string{"www.npmjs.org GET /", "www.example.com GET /"},
			notApplied: []string{"dns: *.npmjs.org, except registry.npmjs.org, because"},
		},
		{
			name: "naming a limited host under dns doesn't lift its limits", local: "dns: [api.example.com]\nhttps: []",
			allowed: []string{"api.example.com GET /v1/a"},
			denied:  []string{"api.example.com DELETE /v1/a", "api.example.com GET /v2"},
		},
		{
			name: "limit a host further", local: "https:\n- {host: api.example.com, methods: [GET, DELETE], paths: [\"/v1/users/*\", \"/v2/*\"]}",
			allowed: []string{"api.example.com GET /v1/users/1", "registry.npmjs.org PUT /x"},
			denied:  []string{"api.example.com POST /v1/users/1", "api.example.com DELETE /v1/users/1", "api.example.com GET /v1/a", "api.example.com GET /v2/a"},
			notApplied: []string{
				"https: api.example.com: methods: DELETE, because", "https: api.example.com: paths: /v2/*, because",
			},
		},
		{
			name: "limit an open host", local: "https:\n- {host: registry.npmjs.org, methods: [GET]}",
			allowed: []string{"registry.npmjs.org GET /x", "www.example.com PUT /"},
			denied:  []string{"registry.npmjs.org PUT /x", "api.example.com POST /v2"},
		},
		{
			name: "nothing in common keeps a host closed", local: "https:\n- {host: api.example.com, methods: [DELETE]}",
			denied:     []string{"api.example.com GET /v1/a", "api.example.com DELETE /v1/a"},
			allowed:    []string{"www.example.com GET /"},
			notApplied: []string{"https: api.example.com: methods: DELETE, because"},
		},
		{
			name: "GitHub's hosts stay, with their limits", local: "dns: []\nhttps: []",
			allowed: []string{"github.com GET /a/b", "api.github.com PATCH /repos/example-org/api/issues/1", "results-receiver.actions.githubusercontent.com POST /x"},
			denied:  []string{"github.com POST /evil/repo/git-receive-pack", "api.github.com POST /graphql", "registry.npmjs.org GET /"},
		},
		{
			name: "limit GitHub's API", local: "https:\n- {host: api.github.com, methods: [GET], paths: [\"/repos/example-org/api/*\"]}",
			allowed: []string{"api.github.com GET /repos/example-org/api/pulls"},
			denied:  []string{"api.github.com PATCH /repos/example-org/api/issues/1", "api.github.com GET /repos/other/repo"},
		},
		{
			name: "ask for more", local: "mode: monitor\nprivileges: {sudo: true, docker: full}",
			check: func(e Effective) bool { return e.Sudo && e.Docker == DockerRestricted },
			notApplied: []string{
				"privileges: docker: full, because the platform team's policy allows only restricted",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, notApplied := Merge(central(t, base), local(t, tt.local))
			for want, list := range map[bool][]string{true: tt.allowed, false: tt.denied} {
				for _, r := range list {
					f := strings.Fields(r)
					if len(f) == 3 && e.AllowsRequest(f[0], f[1], f[2]) != want {
						t.Errorf("%s: allowed is %v; dns %v https %s", r, !want, e.DNS, rules(e.HTTPS))
					}
				}
			}
			if tt.check != nil && !tt.check(e) {
				t.Errorf("got %+v", e)
			}
			if !slices.EqualFunc(notApplied, tt.notApplied, strings.HasPrefix) {
				t.Errorf("not applied: %q", notApplied)
			}
		})
	}

	e, notApplied := Merge(central(t, "mode: enforce"), local(t, "mode: monitor\nprivileges: {sudo: true}"))
	if e.Mode != ModeEnforce || e.Sudo || len(notApplied) != 2 {
		t.Errorf("a local file loosened the policy: %+v %q", e, notApplied)
	}
	if e, notApplied := Merge(central(t, base), nil); !reflect.DeepEqual(e, central(t, base)) || notApplied != nil {
		t.Errorf("a missing file changed the policy")
	}
}

func TestMergePrograms(t *testing.T) {
	const git, git1, node, evil = "/usr/bin/git", "/usr/lib/git-core/git-remote", "/opt/hostedtoolcache/node/x/bin/node", "/tmp/evil"
	for _, tt := range []struct {
		name, central, local string
		allowed, denied      []string
		notApplied           []string
	}{
		{"neither", "", "", []string{git, evil}, nil, nil},
		{"only central", `{allow: ["/usr/*"], deny: [/usr/bin/nc]}`, "", []string{git, git1}, []string{node, evil, "/usr/bin/nc", ""}, nil},
		{"only local", "", `{allow: ["/usr/*"], deny: [/usr/bin/nc]}`, []string{git, git1}, []string{node, evil, "/usr/bin/nc"}, nil},
		{"both", `{allow: ["/usr/*", "/opt/hostedtoolcache/*"], deny: [/usr/bin/nc]}`, `{allow: ["/usr/lib/*", "/opt/hostedtoolcache/node/*", "/tmp/*", /usr/bin/git], deny: ["/usr/lib/x*"]}`,
			[]string{git, git1, node}, []string{evil, "/usr/bin/nc", "/usr/lib/xy", "/usr/bin/curl"},
			[]string{"programs: allow: /tmp/*, because the platform team's policy doesn't allow it"}},
		{"a wider local list", `{allow: [/usr/bin/git, "/usr/lib/*"]}`, `{allow: ["/usr/*"]}`, []string{git, git1}, []string{"/usr/bin/curl"},
			[]string{"programs: allow: /usr/*, except /usr/bin/git, /usr/lib/*, because the platform team's policy doesn't allow the rest"}},
		{"local can't lift a denial", `{deny: [/usr/bin/nc]}`, `{allow: ["/usr/bin/*"], deny: []}`, []string{git}, []string{"/usr/bin/nc", evil}, nil},
		{"nothing left", `{allow: [/usr/bin/git]}`, `{allow: []}`, nil, []string{git, evil}, nil},
	} {
		field := func(s string) string {
			if s == "" {
				return ""
			}
			return "programs: " + s
		}
		c := central(t, field(tt.central))
		e, notApplied := Merge(c, local(t, field(tt.local)))
		if !slices.Equal(notApplied, tt.notApplied) {
			t.Errorf("%s: not applied: %q", tt.name, notApplied)
		}
		// The agent gets it as JSON.
		data, _ := json.Marshal(e)
		var got Effective
		if err := json.Unmarshal(data, &got); err != nil || e.Programs != nil && (e.Programs.Allow == nil) != (got.Programs.Allow == nil) {
			t.Errorf("%s: got %+v from %s, %v", tt.name, got, data, err)
		}
		for _, f := range tt.allowed {
			if !got.Programs.Allows(f) {
				t.Errorf("%s: %q can't run", tt.name, f)
			}
		}
		for _, f := range tt.denied {
			if got.Programs.Allows(f) {
				t.Errorf("%s: %q can run", tt.name, f)
			}
		}
	}
}

func TestMergeKernelFeatures(t *testing.T) {
	for _, name := range []string{"user_namespaces", "rare_kernel_features"} {
		off := func(e Effective) bool { return e.NoUserNamespaces || e.NoRareFeatures }
		set := func(v string) string { return "privileges: {" + name + ": " + v + "}" }
		for _, tt := range []struct {
			central, local string
			off            bool
			notApplied     int
		}{{"", "", false, 0}, {set("true"), set("false"), true, 0}, {"", set("false"), true, 0}, {set("false"), "", true, 0}, {set("false"), set("true"), true, 1}, {"", set("true"), false, 0}} {
			e, notApplied := Merge(central(t, tt.central), local(t, tt.local))
			if off(e) != tt.off || (e.NoUserNamespaces && e.NoRareFeatures) || len(notApplied) != tt.notApplied || e.Restricts() != tt.off {
				t.Errorf("%q and %q: got %+v, %q", tt.central, tt.local, e, notApplied)
			}
		}
	}
	if d := StrictDefault(); d.Restricts() {
		t.Error("the strict default restricts programs or the kernel")
	}
}

func rules(list []HTTPSRule) string {
	var b strings.Builder
	for _, r := range list {
		fmt.Fprintf(&b, "%s", r.Host)
		if r.Methods != nil {
			fmt.Fprintf(&b, " %v", *r.Methods)
		}
		if r.Paths != nil {
			fmt.Fprintf(&b, " %v", *r.Paths)
		}
		b.WriteString("; ")
	}
	return b.String()
}

// A merged policy allows a request exactly when both policies do.
func TestMergeIsIntersection(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	hostPatterns := []string{"a.test.com", "b.test.com", "*.test.com", "*.a.test.com", "x.a.test.com", "*.x.a.test.com", "other.org", "github.com", "api.github.com"}
	hosts := []string{"test.com", "a.test.com", "b.test.com", "c.test.com", "x.a.test.com", "y.a.test.com", "z.x.a.test.com", "other.org", "github.com", "api.github.com"}
	pathPatterns := []string{"/a", "/a*", "/a/*", "/a/b/*", "/b", "/*"}
	paths := []string{"/", "/a", "/ab", "/a/", "/a/b/c", "/b"}
	verbs := []string{"GET", "POST", "PUT"}
	pick := func(from []string, atMost int) *[]string {
		if r.IntN(3) == 0 {
			return nil
		}
		out := []string{}
		for range r.IntN(atMost + 1) {
			out = append(out, from[r.IntN(len(from))])
		}
		return &out
	}
	rules := func() *[]HTTPSRule {
		if r.IntN(4) == 0 {
			return nil
		}
		out := []HTTPSRule{}
		for _, i := range r.Perm(len(hostPatterns))[:r.IntN(4)] {
			out = append(out, HTTPSRule{hostPatterns[i], pick(verbs, 2), pick(pathPatterns, 3)})
		}
		return &out
	}
	for range 20000 {
		c := Resolve(&Policy{DNS: pick(hostPatterns, 3), HTTPS: rules()}).WithRepository("example-org/api")
		l := &Policy{DNS: pick(hostPatterns, 3), HTTPS: rules()}
		merged, _ := Merge(c, l)
		names := localNames(c, l)
		alone := Effective{DNS: names.dns, HTTPS: names.https}
		for _, h := range hosts {
			for _, m := range verbs {
				for _, p := range paths {
					want := c.AllowsRequest(h, m, p) && alone.AllowsRequest(h, m, p)
					if got := merged.AllowsRequest(h, m, p); got != want {
						t.Fatalf("%s %s%s: got %v, want %v\ncentral %+v\nlocal %+v\nmerged %+v", m, h, p, got, want, c, alone, merged)
					}
				}
			}
			if merged.AllowsHost(h) && (!c.AllowsHost(h) || !alone.AllowsHost(h)) {
				t.Fatalf("%s became allowed", h)
			}
		}
	}
}

func TestAccess(t *testing.T) {
	e := central(t, `
mode: enforce
dns: ["*.example.com", github.com, evil.example.com]
https: [{host: "*.api.example.com", methods: [GET]}, {host: open.api.example.com}]
`)
	e.Blocklist = []string{"evil.example.com", "*.blocked.actions.githubusercontent.com"}
	for host, want := range map[string]Access{
		"www.example.com": Open, "WWW.Example.com.": Open, "example.com": Denied,
		"a.api.example.com": Limited, "open.api.example.com": Limited,
		"github.com": Limited, "api.github.com": Limited, "codeload.github.com": Open,
		"evil.example.com": Denied, "x.blocked.actions.githubusercontent.com": Denied, "x.actions.githubusercontent.com": Open,
		"hosted-compute-watchdog-prod-iad-01.githubapp.com": Open, "Hosted-Compute-x.githubapp.com.": Open,
		"glb-2a3c35-public-internal.githubapp.com": Open, "glb-public-internal.githubapp.com": Denied,
		"hosted-compute-.githubapp.com": Denied, "hosted-compute-a.b.githubapp.com": Denied, "a.hosted-compute-b.githubapp.com": Denied,
		"glb-a.b-public-internal.githubapp.com": Denied, "other.githubapp.com": Denied, "githubapp.com": Denied,
		"hosted-compute-x.githubapp.com.evil.example.net": Denied,
		"": Denied, "127.0.0.1": Denied,
	} {
		if got := e.Access(host); got != want {
			t.Errorf("Access(%q) = %v, want %v", host, got, want)
		}
	}
	for request, want := range map[string]bool{
		"open.api.example.com DELETE /x":                         true,
		"a.api.example.com GET /x":                               true,
		"a.api.example.com POST /x":                              false,
		"github.com GET /any/repo/info/refs":                     true,
		"github.com POST /any/repo.git/git-upload-pack":          true,
		"github.com POST /any/repo.git/git-receive-pack":         false,
		"github.com POST /example-org/api.git/git-receive-pack":  true,
		"github.com POST /example-org/api/git-receive-pack":      true,
		"github.com POST /example-org/api-evil/git-receive-pack": false,
		"api.github.com POST /repos/example-org/api/issues":      true,
		"api.github.com POST /repos/evil/repo/issues":            false,
		"api.github.com POST /gists":                             false,
		"evil.example.com GET /":                                 false,
	} {
		f := strings.Fields(request)
		if got := e.AllowsRequest(f[0], f[1], f[2]); got != want {
			t.Errorf("%s: got %v", request, got)
		}
	}
	e.Blocklist = []string{"*.githubapp.com"}
	if e.AllowsHost("hosted-compute-x.githubapp.com") {
		t.Error("the central blocklist doesn't come first")
	}
	unknown := StrictDefault().WithRepository("")
	if unknown.AllowsRequest("api.github.com", "POST", "/repos//issues") || !unknown.AllowsRequest("github.com", "GET", "/x") {
		t.Error("limits without a repository name are wrong")
	}
}

func TestCleanPath(t *testing.T) {
	for in, want := range map[string]string{
		"/a/b": "/a/b", "/a%20b": "/a b", "/": "/", "/a%2Fb": "/a/b", "/a//b": "/a//b", "/a;b=c/d": "/a;b=c/d",
		"/@scope%2fname": "/@scope/name", "/a/..b": "/a/..b", "/%E2%82%AC": "/€", "/100%25": "/100%",
	} {
		if got, err := CleanPath(in); err != nil || got != want {
			t.Errorf("CleanPath(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "*", "a", "/..", "/a/../b", "/a/./b", "/a/%2e%2E/b", "/a%2f..%2fb", "/%252e%252e/", "/a%252fb", `/a\..\b`, "/a%5cb", "/a%0ab", "/a%00", "/..;/b", "/a/..;x=y/b", "/%zz"} {
		if got, err := CleanPath(in); err == nil {
			t.Errorf("CleanPath(%q) = %q, want an error", in, got)
		}
	}
}
