package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"
)

// HealthPath is where agents report that they still watch their job, with POST.
const HealthPath = "/v1/health"

const (
	// HealthInterval is how often an agent reports.
	HealthInterval = 10 * time.Second
	// HealthLimit is how long an agent may be silent. Three reports are missing
	// by then.
	HealthLimit = 3*HealthInterval + 5*time.Second
	// SignatureHeader has the signature of the body in base64, made with the
	// key that the job's policy is bound to.
	SignatureHeader = "Ci-Guard-Signature"
)

// HealthReport is the state of one job's agent. It has only names and counts,
// so nothing from a build can end up in it.
type HealthReport struct {
	// Job is from BindResponse.
	Job string `json:"job"`
	// Number increases with each report, so that an old one can't be sent again.
	Number int64 `json:"number"`
	// Working is false if the agent runs but no longer sees what steps do.
	Working bool `json:"working"`
	// Alerts counts the alerts so far, by name.
	Alerts map[string]int `json:"alerts,omitempty"`
}

// The purpose is signed too, so that a signature is of no use elsewhere.
const healthPurpose = "ci-guard health report\n"

// Sign returns the signature of an encoded HealthReport.
func Sign(key ed25519.PrivateKey, body []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(healthPurpose), body...)))
}

// Signed reports whether signature is of body and made with key, which is a
// public key in base64.
func Signed(key, signature string, body []byte) bool {
	k, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return false
	}
	s, err := base64.StdEncoding.DecodeString(signature)
	return err == nil && ed25519.Verify(k, append([]byte(healthPurpose), body...), s)
}
