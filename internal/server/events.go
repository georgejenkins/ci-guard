package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/georgejenkins/musical-spork/internal/api"
)

const (
	maxHealth = 4 << 10
	// maxEvent is more than GitHub sends for one job.
	maxEvent = 5 << 20
	// EventsPath gets the events of the GitHub App.
	EventsPath = "/v1/github/events"
)

// health records that an agent still watches its job.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHealth))
	var report api.HealthReport
	if err != nil || json.Unmarshal(body, &report) != nil {
		s.fail(w, nil, http.StatusBadRequest, "the request isn't valid", nil)
		return
	}
	id, attempt, _ := strings.Cut(report.Job, "-")
	var b *Binding
	if isID(id) && isID(attempt) {
		if b, err = s.Store.Get(id, attempt); err != nil {
			s.fail(w, nil, http.StatusInternalServerError, "the job's policy can't be read", err)
			return
		}
	}
	// The same answer in both cases tells nobody which jobs exist.
	if b == nil || !api.Signed(b.Key, r.Header.Get(api.SignatureHeader), body) {
		s.fail(w, nil, http.StatusForbidden, "the report isn't from the agent of a known job", nil)
		return
	}
	if !s.Watch.Report(b, &report, time.Now()) {
		s.fail(w, &b.Identity, http.StatusConflict, "a newer report is known", nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// event is what GitHub sends when the state of a job changes.
type event struct {
	Action string `json:"action"`
	Job    struct {
		ID         idText `json:"id"`
		RunID      idText `json:"run_id"`
		RunAttempt idText `json:"run_attempt"`
		Conclusion string `json:"conclusion"`
		RunnerName string `json:"runner_name"`
	} `json:"workflow_job"`
	Repository struct {
		ID       idText `json:"id"`
		FullName string `json:"full_name"`
		Owner    struct {
			ID idText `json:"id"`
		} `json:"owner"`
	} `json:"repository"`
}

// events learns from GitHub which jobs run.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxEvent))
	if err != nil {
		s.fail(w, nil, http.StatusRequestEntityTooLarge, "the event is too large", nil)
		return
	}
	mac := hmac.New(sha256.New, s.EventSecret)
	mac.Write(body)
	sent, err := hex.DecodeString(strings.TrimPrefix(r.Header.Get("X-Hub-Signature-256"), "sha256="))
	if err != nil || !hmac.Equal(sent, mac.Sum(nil)) {
		s.fail(w, nil, http.StatusForbidden, "the event isn't signed with the GitHub App's webhook secret", nil)
		return
	}
	if r.Header.Get("X-GitHub-Event") != "workflow_job" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var e event
	if err := json.Unmarshal(body, &e); err != nil {
		s.fail(w, nil, http.StatusBadRequest, "the event isn't valid", err)
		return
	}
	if err := s.handle(&e); err != nil {
		s.fail(w, nil, http.StatusInternalServerError, "the event couldn't be handled", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handle(e *event) error {
	j := &e.Job
	ref := jobRef{e.Repository.FullName, string(e.Repository.ID), string(j.ID), string(j.RunID), string(j.RunAttempt)}
	if !repositoryName.MatchString(ref.Repository) || slices.Contains([]string{ref.RepositoryID, ref.ID, ref.RunID, ref.Attempt}, "") {
		return errors.New("the event doesn't say which job it is about")
	}
	if !slices.Contains(s.Verifier.owners, string(e.Repository.Owner.ID)) {
		return nil
	}
	switch {
	case e.Action == "in_progress":
		return s.Watch.Started(ref, time.Now())
	case e.Action == "completed" && j.RunnerName != "" && j.Conclusion != "skipped":
		return s.Watch.Ended(ref, time.Now())
	}
	return nil // it never ran
}
