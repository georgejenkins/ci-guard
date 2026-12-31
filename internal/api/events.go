package api

import "github.com/georgejenkins/ci-guard/internal/monitor"

// EventsPath is where agents send what they saw, with POST.
const EventsPath = "/v1/events"

const (
	// MaxEvents is the largest request that the server accepts, in bytes.
	MaxEvents = 1 << 20
	// MaxNames is how many destinations one request may have, and how many
	// programs.
	MaxNames = 1000
)

// EventsReport has what an agent saw since its last one. It is signed like a
// HealthReport.
type EventsReport struct {
	// Job is from BindResponse.
	Job string `json:"job"`
	// Number increases with each report. An agent that got no answer sends the
	// same report again.
	Number int64           `json:"number"`
	Events []monitor.Event `json:"events"`
	// Destinations are where the job's steps went, as in a baseline.
	Destinations []string `json:"destinations,omitempty"`
	// Programs are those that the job's steps started, as in a baseline.
	Programs []string `json:"programs,omitempty"`
	// Last means that the job's steps are done.
	Last bool `json:"last,omitempty"`
}

// EventsResponse says what the server knows about the job's workflow.
type EventsResponse struct {
	// Full means that the server keeps no more events of this job, except
	// alerts.
	Full bool `json:"full,omitempty"`
	// Baseline is null if there is none to compare the job with.
	Baseline *monitor.Baseline `json:"baseline,omitempty"`
}
