package policy

import (
	"slices"
	"strings"
)

// Job is what a verified identity token says about a job.
type Job struct {
	RepositoryID   string
	WorkflowRef    string
	JobWorkflowRef string
	EventName      string
}

// Matches reports whether every field of m that is set matches the job.
func (m *Match) Matches(j Job) bool {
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
		(len(m.EventName) == 0 || len(o.EventName) == 0 ||
			slices.ContainsFunc(m.EventName, func(e string) bool { return slices.Contains(o.EventName, e) }))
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
