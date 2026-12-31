package policy

import (
	"slices"
	"strings"
)

// Job is what a verified identity token says about a job, and the job's ID,
// which only the agent says.
type Job struct {
	RepositoryID   string
	WorkflowRef    string
	JobWorkflowRef string
	EventName      string
	// ID is empty if the agent is too old to say it.
	ID string
}

// Matches reports whether every field of m that is set matches the job.
func (m *Match) Matches(j Job) bool {
	return m.CouldMatch(j) && (len(m.Job) == 0 || slices.Contains(m.Job, j.ID))
}

// CouldMatch is like Matches, but for any job of the same workflow.
func (m *Match) CouldMatch(j Job) bool {
	return (m.RepositoryID == "" || m.RepositoryID == j.RepositoryID) &&
		(m.WorkflowRef == "" || refMatches(m.WorkflowRef, j.WorkflowRef)) &&
		(m.JobWorkflowRef == "" || refMatches(m.JobWorkflowRef, j.JobWorkflowRef)) &&
		(len(m.EventName) == 0 || slices.Contains(m.EventName, j.EventName))
}

// Overlaps reports whether one job could match both m and o. It may also
// report true for a pair of refs that GitHub would never combine.
func (m *Match) Overlaps(o *Match) bool {
	return (m.RepositoryID == "" || o.RepositoryID == "" || m.RepositoryID == o.RepositoryID) &&
		refsOverlap(m.WorkflowRef, o.WorkflowRef) &&
		refsOverlap(m.JobWorkflowRef, o.JobWorkflowRef) &&
		listsOverlap(m.EventName, o.EventName) &&
		listsOverlap(m.Job, o.Job)
}

func listsOverlap(a, b []string) bool {
	return len(a) == 0 || len(b) == 0 || slices.ContainsFunc(a, func(s string) bool { return slices.Contains(b, s) })
}

// GitHub ignores the case of owner and repository names but not of file names
// or refs. An exact comparison can only fail to match, never match too much.
func refMatches(pattern, ref string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(ref, prefix)
	}
	return pattern == ref
}

func refsOverlap(a, b string) bool {
	if a == "" || b == "" {
		return true
	}
	// A pattern is the narrowest ref it covers once its * is removed.
	return refMatches(a, strings.TrimSuffix(b, "*")) || refMatches(b, strings.TrimSuffix(a, "*"))
}
