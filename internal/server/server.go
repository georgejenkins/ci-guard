package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

// Server answers agents.
type Server struct {
	Verifier *Verifier
	Policies *Policies
	Store    *Store
	// GitHub confirms that jobs are running. Without it, a token is enough.
	GitHub *GitHub
	// History keeps what agents saw.
	History *History
	// Watch notices jobs whose agent is stopped or missing.
	Watch *Watch
	// EventSecret is the GitHub App's webhook secret, or empty if GitHub sends
	// no events.
	EventSecret []byte
	Log         *slog.Logger
}

// Handler returns the server's HTTP interface.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("POST "+api.BindPath, s.bind)
	mux.HandleFunc("POST "+api.HealthPath, s.health)
	mux.HandleFunc("POST "+api.EventsPath, s.history)
	if len(s.EventSecret) > 0 {
		mux.HandleFunc("POST "+WebhookPath, s.webhook)
	}
	return mux
}

const (
	maxToken = 16 << 10
	maxBody  = 4 << 10
)

func (s *Server) bind(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) > maxToken {
		s.fail(w, nil, http.StatusUnauthorized, "send the job's identity token as a bearer token", nil)
		return
	}
	var req api.BindRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.fail(w, nil, http.StatusBadRequest, "the request isn't valid", nil)
		return
	}
	if key, err := base64.StdEncoding.Strict().DecodeString(req.Key); err != nil || len(key) != ed25519.PublicKeySize {
		s.fail(w, nil, http.StatusBadRequest, "key must be an Ed25519 public key in base64", nil)
		return
	}
	jobID := r.Header.Get(api.JobHeader)
	if jobID != "" && !policy.IsJobID(jobID) {
		s.fail(w, nil, http.StatusBadRequest, "the job's ID isn't valid", nil)
		return
	}

	id, err := s.Verifier.Verify(ctx, token)
	switch {
	case errors.Is(err, errOwner):
		s.fail(w, nil, http.StatusForbidden, errOwner.Error(), nil)
		return
	case errors.Is(err, errKeys):
		s.fail(w, nil, http.StatusServiceUnavailable, errKeys.Error(), err)
		return
	case err != nil:
		s.fail(w, nil, http.StatusUnauthorized, "the identity token isn't valid", err)
		return
	}

	b, err := s.Store.Get(id.CheckRunID, id.RunAttempt)
	if err != nil {
		s.fail(w, id, http.StatusInternalServerError, "the job's policy can't be read", err)
		return
	}
	created := false
	rules, _ := strconv.Atoi(r.Header.Get(api.RulesHeader))
	tooOld := func(b *Binding) bool {
		if b.Policy.Mode != policy.ModeEnforce || !b.Policy.Restricts() || rules >= api.RulesRestrict {
			return false
		}
		s.fail(w, id, http.StatusUpgradeRequired, "this release of the action doesn't know the policy's rules for programs or parts of the kernel. Use a newer one", nil)
		return true
	}
	if b == nil {
		if s.GitHub != nil {
			if err := s.GitHub.ConfirmJob(ctx, id); errors.Is(err, errNotRunning) || errors.Is(err, errNoAccess) {
				s.fail(w, id, http.StatusForbidden, err.Error(), nil)
				return
			} else if err != nil {
				s.fail(w, id, http.StatusServiceUnavailable, "GitHub hasn't confirmed that the job is running", err)
				return
			}
		}
		var problem *refusal
		if b, problem = s.choose(ctx, id, jobID, req.Key); problem != nil {
			s.fail(w, id, problem.code, problem.message, problem.err)
			return
		}
		if tooOld(b) {
			return
		}
		if b, created, err = s.Store.Create(b); err != nil {
			s.fail(w, id, http.StatusInternalServerError, "the job's policy can't be saved", err)
			return
		}
	}

	if tooOld(b) {
		return
	}
	s.Watch.Bound(b, time.Now())
	log := s.Log.With(jobAttrs(id)...)
	switch {
	case created:
		log.Info("policy bound", "job_id", b.JobID, "policy", b.Name, "version", b.Version, "mode", b.Policy.Mode, "local", b.Local, "entry", b.Entry)
	case b.Key == req.Key:
		log.Info("policy sent again")
	default:
		log.Warn("a second key asked for a job's policy; the first one keeps it")
	}
	res := b.BindResponse
	if rules < api.RulesVisibility {
		// An older agent only monitors less, but it can't read every value.
		res.Policy.TLSVisibility = policy.VisibilityOff
	}
	writeJSON(w, http.StatusOK, res)
}

// refusal says why a job gets no policy.
type refusal struct {
	code    int
	message string
	err     error
}

// unknownJob refuses an agent that didn't say which job it is in.
var unknownJob = &refusal{http.StatusUpgradeRequired, "there are rules for single jobs of this workflow, but this release of the action doesn't say which job it is in. Use a newer one", nil}

// choose makes the policy for a job that has none yet.
func (s *Server) choose(ctx context.Context, id *Identity, jobID, key string) (*Binding, *refusal) {
	set, now := s.Policies.Current(), time.Now().UTC()
	b := &Binding{Identity: *id, JobID: jobID, BindResponse: api.BindResponse{Job: refOf(id).key(), Key: key, Version: set.Version, Time: now}}
	job := id.Job(jobID)
	if jobID == "" && slices.ContainsFunc(set.Candidates(job), func(c *Central) bool { return len(c.File.Match.Job) > 0 }) {
		return nil, unknownJob
	}
	c, e, reason := set.For(job, id.Repository, now)
	if c != nil {
		b.Name = c.Name
	}
	b.Policy, b.Reason = e, reason
	if s.GitHub == nil {
		return b, nil
	}
	file, commit, err := s.GitHub.LocalPolicy(ctx, id.Repository, id.BaseRef)
	if errors.Is(err, errNoAccess) {
		return nil, &refusal{http.StatusForbidden, err.Error(), nil}
	} else if err != nil {
		return nil, &refusal{http.StatusServiceUnavailable, "the repository's own policy can't be read", err}
	} else if file == nil {
		return b, nil
	}
	local, problems := policy.Parse(file, policy.Local)
	if local == nil {
		return nil, &refusal{http.StatusUnprocessableEntity, policy.Invalid(fmt.Sprintf("%s at commit %.12s", policy.LocalFile, commit), problems).Error(), nil}
	}
	workflow := policy.WorkflowFile(id.Repository, id.WorkflowRef)
	if jobID == "" && slices.ContainsFunc(local.Jobs, func(j policy.JobRules) bool { return j.Workflow == workflow && j.Job != "*" }) {
		return nil, unknownJob
	}
	b.Local = commit
	local, b.Entry = local.ForJob(workflow, jobID)
	b.Policy, b.NotApplied = policy.Merge(b.Policy, local)
	return b, nil
}

func (s *Server) fail(w http.ResponseWriter, id *Identity, code int, message string, err error) {
	log := s.Log
	if id != nil {
		log = log.With(jobAttrs(id)...)
	}
	log.Warn("request refused", "status", code, "reason", message, "error", err)
	writeJSON(w, code, api.ErrorResponse{Error: message, Retry: code >= 500})
}

func jobAttrs(id *Identity) []any {
	return []any{"repository", id.Repository, "job", id.CheckRunID, "attempt", id.RunAttempt, "workflow_ref", id.WorkflowRef, "event", id.EventName}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
