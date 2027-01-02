package policy

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// JobRules are what a repository's own policy says about one job. Rules has
// only what differs from the rest of the file.
type JobRules struct {
	// Workflow is a file in .github/workflows, and Job the ID of a job in it, or
	// * for all jobs without an entry of their own.
	Workflow, Job string
	Rules         *Policy
	// Fields are the names of the fields in Rules that the entry has.
	Fields []string

	line, column int
}

func (j *JobRules) String() string { return j.Workflow + "/" + j.Job }

var (
	jobEntry = regexp.MustCompile(`^([^/\s]+\.ya?ml)/(\*|[A-Za-z_][A-Za-z0-9_-]*)$`)
	jobID    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)
)

// IsJobID reports whether GitHub allows s as the ID of a job.
func IsJobID(s string) bool { return len(s) <= 200 && jobID.MatchString(s) }

// WorkflowFile returns the name of a job's workflow file in .github/workflows.
// It is empty if the workflow isn't from repository, which is owner/name. An
// organization can require workflows from elsewhere.
func WorkflowFile(repository, workflowRef string) string {
	file, _, ok := strings.Cut(workflowRef, "@refs/")
	folder := repository + "/.github/workflows/"
	if !ok || repository == "" || len(file) <= len(folder) || !strings.EqualFold(file[:len(folder)], folder) {
		return ""
	}
	return file[len(folder):]
}

// ForJob returns what a repository's own policy means for one job, and the name
// of the entry that says so, or nothing if the job has none.
func (p *Policy) ForJob(workflow, job string) (*Policy, string) {
	out := *p
	out.Jobs = nil
	e := p.Entry(workflow, job)
	if e == nil {
		return &out, ""
	}
	r := e.Rules
	replace(&out.Mode, r.Mode)
	replace(&out.DNS, r.DNS)
	replace(&out.HTTPS, r.HTTPS)
	replace(&out.Tetragon, r.Tetragon)
	replace(&out.BuildProxy, r.BuildProxy)
	replace(&out.KillOn, r.KillOn)
	replace(&out.Credentials, r.Credentials)
	replace(&out.ExpectedAlerts, r.ExpectedAlerts)
	replace(&out.TLSVisibility, r.TLSVisibility)
	if r.Privileges != nil {
		var v Privileges
		set(&v, out.Privileges)
		replace(&v.Sudo, r.Privileges.Sudo)
		replace(&v.Docker, r.Privileges.Docker)
		replace(&v.UserNamespaces, r.Privileges.UserNamespaces)
		replace(&v.RareKernelFeatures, r.Privileges.RareKernelFeatures)
		out.Privileges = &v
	}
	if r.Programs != nil {
		var v Programs
		set(&v, out.Programs)
		replace(&v.Allow, r.Programs.Allow)
		if r.Programs.Deny != nil {
			v.Deny = r.Programs.Deny
		}
		out.Programs = &v
	}
	if r.RiskySettings != nil {
		var v RiskySettings
		set(&v, out.RiskySettings)
		if r.RiskySettings.Variables != nil {
			v.Variables = r.RiskySettings.Variables
		}
		if r.RiskySettings.Programs != nil {
			v.Programs = r.RiskySettings.Programs
		}
		out.RiskySettings = &v
	}
	return &out, e.String()
}

// Entry returns the entry for a job, or nil. One with its ID comes before one
// with *.
func (p *Policy) Entry(workflow, job string) *JobRules {
	for _, id := range []string{job, "*"} {
		if i := slices.IndexFunc(p.Jobs, func(j JobRules) bool { return j.Workflow == workflow && j.Job == id }); i >= 0 {
			return &p.Jobs[i]
		}
	}
	return nil
}

// replace changes a field if v was set.
func replace[T any](dst **T, v *T) {
	if v != nil {
		*dst = v
	}
}

// WorkflowJob is a job in a workflow file.
type WorkflowJob struct {
	// Uses is the reusable workflow that the job calls, or empty.
	Uses string `json:"uses,omitempty"`
	// Matrix means that the job can have several copies.
	Matrix bool `json:"matrix,omitempty"`
}

// WorkflowJobs returns the jobs of a workflow file by their IDs.
func WorkflowJobs(data []byte) (map[string]WorkflowJob, error) {
	var w struct {
		Jobs map[string]struct {
			Uses     string    `yaml:"uses"`
			Strategy yaml.Node `yaml:"strategy"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &w); err != nil {
		return nil, err
	}
	jobs := make(map[string]WorkflowJob, len(w.Jobs))
	for id, j := range w.Jobs {
		if IsJobID(id) {
			jobs[id] = WorkflowJob{j.Uses, !j.Strategy.IsZero()}
		}
	}
	return jobs, nil
}

// CheckJobs warns about entries for jobs that aren't in workflows, which is the
// folder with the repository's workflow files. Such an entry has no effect.
func (p *Policy) CheckJobs(workflows fs.FS) (problems []Problem) {
	for _, j := range p.Jobs {
		warn := func(format string, args ...any) {
			problems = append(problems, Problem{j.line, j.column, true, fmt.Sprintf(format, args...)})
		}
		data, err := fs.ReadFile(workflows, j.Workflow)
		if errors.Is(err, fs.ErrNotExist) {
			warn("this has no effect, because there is no workflow file %s", j.Workflow)
			continue
		}
		if err != nil || j.Job == "*" {
			continue
		}
		jobs, err := WorkflowJobs(data)
		if err != nil {
			continue
		}
		// The jobs of a reusable workflow are in another file.
		reuses := false
		for _, x := range jobs {
			reuses = reuses || x.Uses != ""
		}
		if _, ok := jobs[j.Job]; !ok && !reuses {
			warn("this has no effect, because %s has no job with the ID %s", j.Workflow, j.Job)
		}
	}
	return problems
}

// jobs reads the entries of a repository's own policy.
func (p *parser) jobs(n *yaml.Node) (out []JobRules) {
	if n.Kind != yaml.MappingNode {
		p.errorf(n, "jobs must be a set of fields, such as ci.yml/build")
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		m := jobEntry.FindStringSubmatch(key.Value)
		if m == nil {
			p.errorf(key, "%q isn't a job; write the workflow's file name and the job's ID, such as ci.yml/build, or ci.yml/* for its other jobs", key.Value)
			continue
		}
		j := JobRules{Workflow: m[1], Job: m[2], Rules: new(Policy), line: key.Line, column: key.Column}
		if slices.ContainsFunc(out, func(o JobRules) bool { return o.String() == j.String() }) {
			p.errorf(key, "%s is set twice", key.Value)
			continue
		}
		if fields, ok := p.mapping(value, "the entry for "+key.Value, ruleFields...); ok {
			p.rules(fields, j.Rules)
			j.Fields = slices.DeleteFunc(slices.Clone(ruleFields), func(name string) bool { return fields[name] == nil })
			out = append(out, j)
		}
	}
	return out
}
