package policy

import (
	"encoding/json"
	"math/rand/v2"
	"slices"
	"testing"
)

const buildYML = "example-org/api/.github/workflows/build.yml@"

func TestMatches(t *testing.T) {
	job := Job{RepositoryID: "1", WorkflowRef: buildYML + "refs/heads/main", JobWorkflowRef: "example-org/shared/.github/workflows/x.yml@refs/tags/v1", EventName: "push", ID: "publish"}
	for _, tt := range []struct {
		name string
		m    Match
		want bool
	}{
		{"all fields", Match{"1", job.WorkflowRef, job.JobWorkflowRef, []string{"schedule", "push"}, []string{"build", "publish"}}, true},
		{"one field", Match{RepositoryID: "1"}, true},
		{"other repository", Match{RepositoryID: "11"}, false},
		{"other branch", Match{WorkflowRef: buildYML + "refs/heads/mai"}, false},
		{"longer branch", Match{WorkflowRef: buildYML + "refs/heads/main2"}, false},
		{"wildcard", Match{WorkflowRef: buildYML + "refs/heads/*"}, true},
		{"wildcard for pull requests", Match{WorkflowRef: buildYML + "refs/pull/*"}, false},
		{"other reusable workflow", Match{RepositoryID: "1", JobWorkflowRef: buildYML + "refs/heads/main"}, false},
		{"other event", Match{RepositoryID: "1", EventName: []string{"pull_request"}}, false},
		{"other job", Match{RepositoryID: "1", Job: []string{"build"}}, false},
	} {
		if got := tt.m.Matches(job); got != tt.want {
			t.Errorf("%s: got %v", tt.name, got)
		}
	}
	// A token without a claim must not match a policy that asks for it.
	if (&Match{RepositoryID: "1"}).Matches(Job{}) || (&Match{JobWorkflowRef: buildYML + "*"}).Matches(Job{RepositoryID: "1"}) {
		t.Error("a missing claim matched")
	}
	m := Match{RepositoryID: "1", Job: []string{"publish"}}
	if unknown := (Job{RepositoryID: "1"}); m.Matches(unknown) || !m.CouldMatch(unknown) || m.CouldMatch(Job{RepositoryID: "2"}) {
		t.Error("a job whose ID isn't known must only be able to match")
	}
}

func TestOverlaps(t *testing.T) {
	main, heads, pulls := buildYML+"refs/heads/main", buildYML+"refs/heads/*", buildYML+"refs/pull/*"
	for _, tt := range []struct {
		name string
		a, b Match
		want bool
	}{
		{"same", Match{RepositoryID: "1"}, Match{RepositoryID: "1"}, true},
		{"different repositories", Match{RepositoryID: "1", WorkflowRef: main}, Match{RepositoryID: "2", WorkflowRef: main}, false},
		{"branches and pull requests", Match{RepositoryID: "1", WorkflowRef: heads}, Match{RepositoryID: "1", WorkflowRef: pulls}, false},
		{"branch inside wildcard", Match{RepositoryID: "1", WorkflowRef: heads}, Match{RepositoryID: "1", WorkflowRef: main}, true},
		{"different fields", Match{RepositoryID: "1"}, Match{WorkflowRef: main}, true},
		{"different events", Match{RepositoryID: "1", EventName: []string{"push"}}, Match{RepositoryID: "1", EventName: []string{"schedule"}}, false},
		{"different jobs", Match{RepositoryID: "1", Job: []string{"build", "test"}}, Match{RepositoryID: "1", Job: []string{"publish"}}, false},
		{"one job and all", Match{RepositoryID: "1", Job: []string{"build"}}, Match{RepositoryID: "1"}, true},
		{"shared event", Match{RepositoryID: "1", EventName: []string{"push"}}, Match{EventName: []string{"schedule", "push"}}, true},
	} {
		if tt.a.Overlaps(&tt.b) != tt.want || tt.b.Overlaps(&tt.a) != tt.want {
			t.Errorf("%s: want %v both ways", tt.name, tt.want)
		}
	}
}

// Two policies that don't overlap must never match the same job.
func TestOverlapsIsComplete(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	pick := func(s ...string) string { return s[r.IntN(len(s))] }
	refs := []string{"a", "ab", "abc", "b"}
	pattern := func() string { return pick("", "a", "a*", "ab", "ab*", "abc", "b*") }
	match := func() *Match {
		m := &Match{RepositoryID: pick("", "1", "2"), WorkflowRef: pattern(), JobWorkflowRef: pattern()}
		for _, e := range []string{"push", "schedule"} {
			if r.IntN(3) == 0 {
				m.EventName = append(m.EventName, e)
			}
		}
		for _, id := range []string{"build", "publish"} {
			if r.IntN(3) == 0 {
				m.Job = append(m.Job, id)
			}
		}
		return m
	}
	disjoint := 0
	for range 20000 {
		a, b := match(), match()
		if a.Overlaps(b) {
			continue
		}
		disjoint++
		for _, id := range []string{"1", "2"} {
			for _, w := range refs {
				for _, jw := range refs {
					for _, e := range []string{"push", "schedule"} {
						for _, job := range []string{"", "build", "publish"} {
							if j := (Job{id, w, jw, e, job}); a.Matches(j) && b.Matches(j) {
								t.Fatalf("%+v and %+v both match %+v", a, b, j)
							}
						}
					}
				}
			}
		}
	}
	if disjoint < 1000 {
		t.Errorf("only %d pairs were tested", disjoint)
	}
}

func TestResolve(t *testing.T) {
	parse := func(s string) *Policy {
		p, problems := Parse([]byte("version: 1\nmatch: {repository_id: \"1\"}\n"+s), Central)
		if p == nil {
			t.Fatal(problems)
		}
		return p
	}
	strict, _ := json.Marshal(StrictDefault())
	if got, _ := json.Marshal(Resolve(parse(""))); string(got) != string(strict) {
		t.Errorf("a policy that sets nothing is %s, want the strict default", got)
	}
	e := Resolve(parse("mode: monitor\ndns: [a.example.com]\nhttps: [{host: b.example.com, methods: []}]\ntetragon: []\nprivileges: {sudo: true, docker: none}\nbuild_proxy: true\nkill_on: [raw-socket]\n"))
	if e.Mode != ModeMonitor || !e.Sudo || e.Docker != DockerNone || !e.BuildProxy || len(e.Tetragon) != 0 || !slices.Equal(e.KillOn, []string{"raw-socket"}) {
		t.Errorf("got %+v", e)
	}
	// "Allow nothing" and "no limit" must stay different on the way to a VM.
	data, _ := json.Marshal(e)
	var back Effective
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if r := back.HTTPS[0]; r.Methods == nil || len(*r.Methods) != 0 || r.Paths != nil {
		t.Errorf("https rule became %+v", r)
	}
	e = e.WithRepository("example-org/api")
	for host, want := range map[string]bool{
		"a.example.com": true, "A.Example.com.": true, "b.example.com": true, "c.example.com": false, "example.com": false,
		"github.com": true, "pipelines.actions.githubusercontent.com": true, "raw.githubusercontent.com": false, "evil.blob.core.windows.net": false,
	} {
		if e.AllowsHost(host) != want {
			t.Errorf("AllowsHost(%s) = %v", host, !want)
		}
	}
}
