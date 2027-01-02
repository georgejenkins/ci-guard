package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/georgejenkins/ci-guard/internal/github"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

// Tickets keeps what guard jobs were given. A guard job is the only one in a
// workflow that needs an identity token. It gets a ticket for each of the other
// jobs, which then get their policies without a token of their own.
//
// Steps can read the tickets of their whole run, and so can anyone who can read
// its log, once a job has used its own. So a ticket is no proof of much: it works
// only for a job of the same run that GitHub shows as running, and only for the
// first key that asks.
type Tickets struct{ dir string }

// guard is a guard job and what it was given. It never changes.
type guard struct {
	Identity Identity `json:"identity"`
	// Jobs has the tickets by the ID of the job in the workflow file.
	Jobs map[string]ticket `json:"jobs"`
}

type ticket struct {
	Ticket string `json:"ticket"`
	policy.WorkflowJob
}

// OpenTickets returns a store in dir, which it creates if needed.
func OpenTickets(dir string) (*Tickets, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Tickets{dir}, nil
}

func (t *Tickets) file(ref string) string { return filepath.Join(t.dir, ref+".json") }

// get returns what a guard job was given, or nil.
func (t *Tickets) get(checkRunID, runAttempt string) (*guard, error) {
	if t == nil || !isID(checkRunID) || !isID(runAttempt) {
		return nil, nil
	}
	name := t.file(jobKey(checkRunID, runAttempt))
	data, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	g := new(guard)
	if err := json.Unmarshal(data, g); err != nil {
		return nil, fmt.Errorf("reading %s: %w", name, err)
	}
	return g, nil
}

// create makes a ticket for each job. If the guard job has some already, it
// returns those, so that the guard job can ask again.
func (t *Tickets) create(id *Identity, jobs map[string]policy.WorkflowJob) (*guard, error) {
	ref := refOf(id).key()
	g := &guard{*id, make(map[string]ticket, len(jobs))}
	for name, job := range jobs {
		g.Jobs[name] = ticket{ref + "-" + rand.Text(), job}
	}
	data, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}
	if created, err := createFile(t.file(ref), data); err != nil || created {
		return g, err
	}
	return t.get(id.CheckRunID, id.RunAttempt)
}

// find returns the guard job that a ticket is from, and the ID of the job that
// it is for. It returns nil if nobody was given the ticket.
func (t *Tickets) find(text string) (*guard, string, error) {
	parts := strings.SplitN(text, "-", 3)
	if len(parts) != 3 {
		return nil, "", nil
	}
	g, err := t.get(parts[0], parts[1])
	if g == nil {
		return nil, "", err
	}
	for job, given := range g.Jobs {
		if subtle.ConstantTimeCompare([]byte(given.Ticket), []byte(text)) == 1 {
			return g, job, nil
		}
	}
	return nil, "", nil
}

// use notes which job uses a ticket that is for one job only. It returns the one
// that holds the ticket in this attempt, which is the first one that asked. Jobs
// that are run again use the ticket of an earlier attempt.
func (t *Tickets) use(g *guard, job string, id *Identity) (checkRunID string, err error) {
	name := filepath.Join(t.dir, refOf(&g.Identity).key()+"-"+job+"-"+id.RunAttempt+".used")
	created, err := createFile(name, []byte(id.CheckRunID))
	if err != nil || created {
		return id.CheckRunID, err
	}
	data, err := os.ReadFile(name)
	return string(data), err
}

// Prune deletes the tickets of runs that ended long ago.
func (t *Tickets) Prune(now time.Time) error { return prune(t.dir, now) }

var workflowFile = regexp.MustCompile(`^([^/]+/[^/]+)/(\.github/workflows/[^/@]+\.ya?ml)$`)

// splitWorkflow splits the full name of a workflow file, such as
// example-org/ci-guard/.github/workflows/identify.yml, into the repository and the
// file's name there.
func splitWorkflow(s string) (repository, name string, ok bool) {
	m := workflowFile.FindStringSubmatch(s)
	if m == nil || !repositoryName.MatchString(m[1]) {
		return "", "", false
	}
	return m[1], m[2], true
}

// IsWorkflowFile reports whether s is the full name of a workflow file.
func IsWorkflowFile(s string) bool {
	_, _, ok := splitWorkflow(s)
	return ok
}

// isIdentifyWorkflow reports whether ref is a version of the workflow that may
// ask for tickets.
func (s *Server) isIdentifyWorkflow(ref string) bool {
	file, _, _ := strings.Cut(ref, "@")
	return s.IdentifyWorkflow != "" && strings.EqualFold(file, s.IdentifyWorkflow)
}

// tickets gives a guard job a ticket for each other job of its workflow.
func (s *Server) tickets(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) > maxToken {
		s.fail(w, nil, http.StatusUnauthorized, needToken, nil)
		return
	}
	id := s.verify(ctx, w, token)
	if id == nil {
		return
	}
	switch {
	case s.IdentifyWorkflow == "" || s.GitHub == nil:
		s.fail(w, id, http.StatusForbidden, "this server gives no tickets, because it runs without --identify-workflow", nil)
		return
	case !s.isIdentifyWorkflow(id.JobWorkflowRef):
		// Any step of a job with a token could ask. Only this workflow is sure to
		// run nothing else.
		s.fail(w, id, http.StatusForbidden, "only a job of "+s.IdentifyWorkflow+" gets tickets, and this one is of "+id.JobWorkflowRef, nil)
		return
	}
	g, err := s.Tickets.get(id.CheckRunID, id.RunAttempt)
	if err != nil {
		s.fail(w, id, http.StatusInternalServerError, "the tickets can't be read", err)
		return
	}
	if g == nil {
		if !s.confirm(ctx, w, id) {
			return
		}
		jobs, problem := s.workflowJobs(ctx, id)
		if problem != nil {
			s.fail(w, id, problem.code, problem.message, problem.err)
			return
		}
		if g, err = s.Tickets.create(id, jobs); err != nil {
			s.fail(w, id, http.StatusInternalServerError, "the tickets can't be saved", err)
			return
		}
	}
	res := make(map[string]string, len(g.Jobs))
	for job, t := range g.Jobs {
		res[job] = t.Ticket
	}
	s.Log.With(jobAttrs(id)...).Info("tickets given", "jobs", len(res))
	writeJSON(w, http.StatusOK, res)
}

// workflowJobs returns the jobs that a guard job's workflow has beside it. They
// are in the file that started the run, at the commit that GitHub read it from.
func (s *Server) workflowJobs(ctx context.Context, id *Identity) (map[string]policy.WorkflowJob, *refusal) {
	file, _, _ := strings.Cut(id.WorkflowRef, "@")
	repository, name, ok := splitWorkflow(file)
	if !ok || !commitID.MatchString(id.WorkflowSHA) {
		return nil, &refusal{http.StatusForbidden, "the identity token doesn't say which workflow file the run is from", nil}
	}
	data, err := s.GitHub.File(ctx, repository, name, id.WorkflowSHA)
	if errors.Is(err, errNoAccess) {
		return nil, &refusal{http.StatusForbidden, err.Error(), nil}
	} else if github.IsStatus(err, http.StatusNotFound) {
		return nil, &refusal{http.StatusForbidden, "the workflow file " + file + " can't be found", err}
	} else if err != nil {
		return nil, &refusal{http.StatusServiceUnavailable, "the workflow file can't be read", err}
	}
	jobs, err := policy.WorkflowJobs(data)
	if err != nil {
		return nil, &refusal{http.StatusUnprocessableEntity, "the workflow file " + file + " can't be understood", err}
	}
	for id, job := range jobs {
		if s.isIdentifyWorkflow(job.Uses) {
			delete(jobs, id)
		}
	}
	return jobs, nil
}

// ticketed is a job that asks with a ticket.
type ticketed struct {
	guard *guard
	job   string // whose ticket it is
}

// redeem returns the job that asks with a ticket, and its ID, or nil after it has
// answered a request that isn't valid. All but the job's own numbers comes from
// the guard job, which is in the same run.
func (s *Server) redeem(w http.ResponseWriter, text, checkRunID, runAttempt, jobID string) (*Identity, string, *ticketed) {
	if !isID(checkRunID) || !isID(runAttempt) {
		s.fail(w, nil, http.StatusBadRequest, "a request with a ticket needs the job's check_run_id and run_attempt", nil)
		return nil, "", nil
	}
	g, job, err := s.Tickets.find(text)
	if err != nil {
		s.fail(w, nil, http.StatusInternalServerError, "the tickets can't be read", err)
		return nil, "", nil
	} else if g == nil {
		s.fail(w, nil, http.StatusUnauthorized, "the ticket isn't valid", nil)
		return nil, "", nil
	}
	id := g.Identity
	id.CheckRunID, id.RunAttempt = checkRunID, runAttempt
	// The guard job's own workflow file and runner say nothing about this job.
	id.JobWorkflowRef, id.RunnerEnvironment = "", ""
	if g.Jobs[job].Uses != "" {
		// The jobs of a reusable workflow have IDs of their own. Nothing proves
		// that the job is in that workflow, so a policy can't match on it.
		return &id, jobID, &ticketed{g, job}
	}
	id.JobWorkflowRef = id.WorkflowRef
	if jobID != "" && jobID != job {
		s.fail(w, &id, http.StatusForbidden, "this is the job "+jobID+", but its ticket is for the job "+job, nil)
		return nil, "", nil
	}
	return &id, job, &ticketed{g, job}
}

// claim makes sure that no other job has used the ticket. It returns false after
// it has refused the job.
func (s *Server) claim(w http.ResponseWriter, t *ticketed, id *Identity) bool {
	if g := t.guard.Jobs[t.job]; g.Uses != "" || g.Matrix {
		return true // it is for several jobs
	}
	first, err := s.Tickets.use(t.guard, t.job, id)
	if err != nil {
		s.fail(w, id, http.StatusInternalServerError, "the tickets can't be saved", err)
		return false
	}
	if first == id.CheckRunID {
		return true
	}
	s.Watch.Reused(jobKey(first, id.RunAttempt))
	s.fail(w, id, http.StatusConflict, "another job has used the ticket of the job "+t.job, nil)
	return false
}
