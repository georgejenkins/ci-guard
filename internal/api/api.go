// Package api defines what agents and the policy server send each other.
package api

import (
	"time"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

// BindPath is where agents ask for a policy, with POST.
const BindPath = "/v1/bind"

const (
	// TicketsPath is where a guard job asks for tickets, with POST and its
	// identity token. The answer is a JSON object that has one for each job ID.
	TicketsPath = "/v1/tickets"
	// TicketScheme comes before a ticket in the Authorization header. An identity
	// token has Bearer there.
	TicketScheme = "Ticket"
)

const (
	// RulesHeader says which rules of a policy an agent knows. The first
	// release doesn't send it. An agent ignores what it doesn't know, so the
	// server has to tell.
	RulesHeader = "Ci-Guard-Rules"
	// Rules is what this release knows. The numbers are those of the releases
	// that learned something new.
	Rules = RulesVisibility
	// RulesRestrict is for what policy.Effective.Restricts is about.
	RulesRestrict = 2
	// RulesVisibility is for each value of tls_visibility.
	RulesVisibility = 3
	// JobHeader has the ID of the job in its workflow file. Older agents don't
	// send it. It isn't part of the request's body, because older servers refuse
	// what they don't know there.
	JobHeader = "Ci-Guard-Job"
)

// BindRequest asks for a job's policy. The identity token or the ticket goes in
// the Authorization header.
type BindRequest struct {
	// Key is an Ed25519 public key in base64, made by the agent for this job.
	Key string `json:"key"`
	// CheckRunID and RunAttempt say which job asks. They are only for requests
	// with a ticket, because an identity token has them.
	CheckRunID string `json:"check_run_id,omitempty"`
	RunAttempt string `json:"run_attempt,omitempty"`
}

// BindResponse is the policy that holds for the job.
type BindResponse struct {
	// Job is what the server calls the job.
	Job string `json:"job"`
	// Key is the key that the job is bound to. If it isn't the one in the
	// request, something else in the job asked first.
	Key string `json:"key"`
	// Name is the central policy's file, or empty for the strict default.
	Name    string `json:"name"`
	Version string `json:"version"`
	// Reason says why the strict default applies, and in which mode.
	Reason string `json:"reason,omitempty"`
	// Local is the commit that the repository's own policy is from, or empty
	// if it has none.
	Local string `json:"local,omitempty"`
	// Entry is the entry under jobs in it that covers the job, or empty.
	Entry string `json:"entry,omitempty"`
	// NotApplied lists what the repository's own policy asks for but the
	// central one doesn't allow.
	NotApplied []string         `json:"not_applied,omitempty"`
	Policy     policy.Effective `json:"policy"`
	Time       time.Time        `json:"time"`
}

// ErrorResponse says why a request failed.
type ErrorResponse struct {
	Error string `json:"error"`
	// Retry is true if the same request may work soon.
	Retry bool `json:"retry"`
}
