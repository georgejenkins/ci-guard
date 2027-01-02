package server

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

// The alerts that the server raises itself. It can't be switched off from
// inside a job.
const (
	// AlertSilent means that a job goes on without reports from its agent.
	AlertSilent = "agent-silent"
	// AlertBlind means that an agent says that it no longer sees what steps do.
	AlertBlind = "monitoring-stopped"
	// AlertMissing means that a job ran without asking for its policy.
	AlertMissing = "never-checked-in"
	// AlertReused means that something other than a job's agent used the job's
	// ticket.
	AlertReused = "ticket-reused"
)

const (
	// checkInLimit is how long a job may run before its agent asks for the
	// policy. Service containers and container actions start first.
	checkInLimit = 5 * time.Minute
	// askAgain is how long to wait after GitHub gave no answer.
	askAgain = 30 * time.Second
	// longestJob is how long GitHub lets a job run on a hosted runner, and some
	// more.
	longestJob = 7 * time.Hour
)

// Watch notices jobs that run without a working agent.
type Watch struct {
	Policies *Policies
	Store    *Store
	History  *History // keeps the alerts
	Tickets  *Tickets // says which jobs are guard jobs
	// GitHub says whether a job still runs. Without it, a job that ended looks
	// the same as one whose agent was stopped, so there are no alerts for that.
	GitHub *GitHub
	// Cancel stops the runs of such jobs, if their policy is in enforce mode.
	Cancel bool
	Log    *slog.Logger

	mu   sync.Mutex
	jobs map[string]*watched
}

// watched is a job that GitHub hasn't said is over.
type watched struct {
	jobRef
	bound  bool        // the job has asked for its policy
	mode   policy.Mode // of its policy, or of the one it should have asked for
	last   time.Time   // the last report, or when the job started
	number int64       // of the last report
	// stopped is the alert that made the agent stop the job, or empty.
	stopped string
	alerts  map[string]int
	// next is when to look at the job again, at the earliest.
	next time.Time
	// suspect means that GitHub said once that the job runs without its agent.
	// The VM may just have been on its way out.
	suspect bool
	raised  string // the server's own alert, if there was one
	cancels int    // how often its run was cancelled
	reused  bool   // something else used its ticket
	ended   bool
}

// jobRef is what GitHub needs to find a job.
type jobRef struct {
	Repository, RepositoryID, ID, RunID, Attempt string
}

func (j jobRef) key() string { return jobKey(j.ID, j.Attempt) }

func jobKey(id, attempt string) string { return id + "-" + attempt }

func refOf(id *Identity) jobRef {
	return jobRef{id.Repository, id.RepositoryID, id.CheckRunID, id.RunID, id.RunAttempt}
}

func (j jobRef) attrs() []any {
	return []any{"repository", j.Repository, "job", j.ID, "attempt", j.Attempt, "run", "https://github.com/" + j.Repository + "/actions/runs/" + j.RunID}
}

// Load goes on with the jobs that were running before a restart.
func (w *Watch) Load(now time.Time) error {
	list, err := w.Store.Since(now.Add(-longestJob))
	for _, b := range list {
		w.Bound(b, now)
	}
	return err
}

// Bound starts to watch a job that has just been given its policy.
func (w *Watch) Bound(b *Binding, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.bound(b, now)
}

func (w *Watch) bound(b *Binding, now time.Time) *watched {
	ref := refOf(&b.Identity)
	j := w.jobs[ref.key()]
	if j == nil {
		j = &watched{jobRef: ref}
		w.add(j)
	}
	if !j.bound {
		if j.raised != "" {
			w.Log.With(j.attrs()...).Warn("the job has now asked for its policy")
		}
		j.bound, j.mode, j.last, j.next, j.raised = true, b.Policy.Mode, now, time.Time{}, ""
	}
	return j
}

// Reused raises an alert, once, for a job whose ticket something else used too.
func (w *Watch) Reused(key string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if j := w.jobs[key]; j != nil && !j.reused {
		j.reused = true
		w.note(j, AlertReused, "something besides this job's agent asked for a policy with its ticket")
	}
}

func (w *Watch) add(j *watched) {
	if w.jobs == nil {
		w.jobs = make(map[string]*watched)
	}
	w.jobs[j.key()] = j
}

// Report records what an agent said about its job. It returns false for a
// report that isn't newer than the last one.
func (w *Watch) Report(b *Binding, r *api.HealthReport, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	j := w.bound(b, now)
	if r.Number <= j.number {
		return false
	}
	j.number, j.last, j.suspect = r.Number, now, false
	log := w.Log.With(j.attrs()...)
	for _, name := range slices.Sorted(maps.Keys(r.Alerts)) {
		// The agent's VM may be in someone else's hands.
		if n := r.Alerts[name]; slices.Contains(policy.Alerts, name) && n > j.alerts[name] {
			if j.alerts == nil {
				j.alerts = make(map[string]int)
			}
			j.alerts[name] = n
			log.Warn("alert", "alert", name, "from", "agent", "count", n, "mode", j.mode)
		}
	}
	if slices.Contains(policy.Alerts, r.Stopped) && j.stopped == "" {
		j.stopped = r.Stopped
		log.Warn("the agent stopped the job", "alert", r.Stopped)
	}
	switch {
	case !r.Working && j.raised == "":
		j.next = now
		w.raise(j, AlertBlind, "the agent no longer sees what the job's steps do")
	case r.Working && j.raised == AlertSilent:
		j.raised = ""
		log.Warn("the agent reports again")
	}
	return true
}

// Started expects a job to ask for its policy soon.
func (w *Watch) Started(ref jobRef, now time.Time) error {
	if !w.Policies.Current().Covers(ref.RepositoryID) {
		return nil
	}
	b, err := w.Store.Get(ref.ID, ref.Attempt)
	if err != nil || b != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.jobs[ref.key()] == nil {
		w.add(&watched{jobRef: ref, last: now})
	}
	return nil
}

// Ended stops watching a job. It is the last chance to notice that the job
// never asked for its policy.
func (w *Watch) Ended(ref jobRef, now time.Time) error {
	if err := w.Started(ref, now); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if j := w.jobs[ref.key()]; j != nil {
		j.ended = true
		if j.bound || j.raised != "" {
			delete(w.jobs, ref.key())
		}
	}
	return nil
}

// raise logs an alert. w.mu must be held.
func (w *Watch) raise(j *watched, name, detail string) {
	j.raised = name
	w.note(j, name, detail)
}

// note logs and keeps an alert that changes nothing else. w.mu must be held.
func (w *Watch) note(j *watched, name, detail string) {
	log := w.Log.With(j.attrs()...)
	log.Error("alert", "alert", name, "from", "server", "mode", j.mode, "detail", detail)
	if err := w.History.Note(j.jobRef, j.bound, name, detail, time.Now().UTC()); err != nil {
		log.Error("the alert couldn't be saved", "error", err)
	}
}

// Run looks for silent jobs until ctx ends.
func (w *Watch) Run(ctx context.Context) {
	tick := time.NewTicker(api.HealthInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			w.Check(ctx, time.Now())
		}
	}
}

// Check looks at every job whose agent is late.
func (w *Watch) Check(ctx context.Context, now time.Time) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, j := range w.late(now) {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			w.check(ctx, j, now)
		})
	}
	wg.Wait()
}

func (w *Watch) late(now time.Time) (list []*watched) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, j := range w.jobs {
		limit := checkInLimit
		if j.bound {
			limit = api.HealthLimit
		}
		if (j.ended || j.raised != "" || now.Sub(j.last) > limit) && !now.Before(j.next) {
			list = append(list, j)
		}
	}
	return list
}

func (w *Watch) check(ctx context.Context, j *watched, now time.Time) {
	log := w.Log.With(j.attrs()...)
	w.mu.Lock()
	missing := !j.bound && j.raised == ""
	reports := now.Sub(j.last) <= api.HealthLimit
	w.mu.Unlock()
	if missing {
		// A guard job runs without an agent.
		if g, err := w.Tickets.get(j.ID, j.Attempt); g != nil {
			w.forget(j)
			return
		} else if err != nil {
			log.Warn("the tickets can't be read", "error", err)
		}
	}

	var running bool
	var why string
	var err error
	mode := policy.ModeMonitor
	switch {
	case w.GitHub == nil && !missing && reports:
		running = true
	case w.GitHub == nil && !missing:
		log.Info("the agent's reports have ended. Without a GitHub App, the server can't tell whether the job has too")
	case w.GitHub == nil:
		why = "the job didn't ask for its policy"
	case !missing:
		running, err = w.GitHub.Running(ctx, j.jobRef)
	default:
		var r *run
		if r, err = w.GitHub.Run(ctx, j.jobRef); err != nil {
			break
		}
		running = true
		if r.fork() {
			// It has neither secrets nor an identity token, so its agent uses
			// the strict default without asking.
			log.Info("a job of a pull request from a fork runs without this server's policy")
			w.forget(j)
			return
		}
		why, mode = r.expected(w.Policies.Current(), j.jobRef, now)
	}
	if err != nil {
		log.Warn("GitHub gave no answer about a job without a working agent", "error", err)
	}

	w.mu.Lock()
	switch {
	case missing == j.bound: // it asked for its policy in the meantime
		w.mu.Unlock()
		return
	case err != nil:
		j.next = now.Add(askAgain)
		w.mu.Unlock()
		return
	case missing:
		j.mode = mode
		w.raise(j, AlertMissing, why)
		running = running && !j.ended
	case !running || j.last.After(now) || j.raised != "":
	case !j.suspect:
		j.suspect = true
	default:
		w.raise(j, AlertSilent, "the job goes on, but its agent has stopped reporting. A step may have stopped it")
	}
	if !running {
		delete(w.jobs, j.key())
		w.mu.Unlock()
		return
	}
	stop := w.Cancel && j.raised != "" && j.mode == policy.ModeEnforce
	// Steps that always run also do so after a normal cancellation.
	force := j.cancels > 0
	switch {
	case stop:
		j.next = now.Add(askAgain)
		j.cancels++
	case j.raised != "":
		j.next = now.Add(10 * askAgain)
	}
	w.mu.Unlock()
	if !stop {
		return
	}
	if err := w.GitHub.CancelRun(ctx, j.jobRef, force); err != nil {
		log.Error("the run couldn't be cancelled. The GitHub App needs the actions: write permission", "error", err)
	} else {
		log.Warn("the run was cancelled", "force", force)
	}
}

func (w *Watch) forget(j *watched) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.jobs, j.key())
}

// run is what GitHub says about a workflow run.
type run struct {
	Event      string `json:"event"`
	Path       string `json:"path"`
	HeadBranch string `json:"head_branch"`
	Head       struct {
		FullName string `json:"full_name"`
	} `json:"head_repository"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
}

func (r *run) fork() bool {
	return r.Event == "pull_request" && !strings.EqualFold(r.Head.FullName, r.Repository.FullName)
}

func (r *run) workflow() string {
	path, _, _ := strings.Cut(r.Path, "@")
	return path
}

// expected finds the policy that the job should have asked for. GitHub's record
// of a run doesn't have all that an identity token says, so it is a good guess.
func (r *run) expected(s *Set, j jobRef, now time.Time) (why string, mode policy.Mode) {
	refs := []string{"refs/heads/" + r.HeadBranch, "refs/tags/" + r.HeadBranch}
	if r.Event == "pull_request" {
		// Policies for pull requests cover all of them.
		refs = []string{"refs/pull/0/merge"}
	}
	name, mode := "none", policy.ModeMonitor
	for _, ref := range refs {
		at := j.Repository + "/" + r.workflow() + "@" + ref
		// Several can cover a workflow, each for some of its jobs.
		var names []string
		for _, c := range s.Candidates(policy.Job{RepositoryID: j.RepositoryID, WorkflowRef: at, JobWorkflowRef: at, EventName: r.Event}) {
			names = append(names, c.Name)
			if policy.Resolve(c.File).Mode == policy.ModeEnforce {
				mode = policy.ModeEnforce
			}
		}
		if len(names) > 0 {
			name = strings.Join(names, " or ")
			break
		}
	}
	if name == "none" {
		e, _ := s.Settings.Unlisted(now)
		mode = e.Mode
	}
	return "the job didn't ask for its policy. Its workflow may not start with ci-guard, or the runner isn't supported. Workflow: " + r.workflow() + ", event: " + r.Event + ", central policy: " + name, mode
}
