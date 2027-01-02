// Package server is the policy server. It checks who a job is, picks the
// central policy for it and binds the two together for the life of the job.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

// GitHubIssuer signs the identity tokens of GitHub Actions jobs.
const GitHubIssuer = "https://token.actions.githubusercontent.com"

// Identity is a job, as described by a verified token.
type Identity struct {
	CheckRunID        string `json:"check_run_id"`
	RunID             string `json:"run_id"`
	RunAttempt        string `json:"run_attempt"`
	Repository        string `json:"repository"`
	RepositoryID      string `json:"repository_id"`
	OwnerID           string `json:"repository_owner_id"`
	WorkflowRef       string `json:"workflow_ref"`
	WorkflowSHA       string `json:"workflow_sha,omitempty"`
	JobWorkflowRef    string `json:"job_workflow_ref"`
	EventName         string `json:"event_name"`
	RunnerEnvironment string `json:"runner_environment"`
	// BaseRef is the branch that a pull request would change. It is empty for
	// other events.
	BaseRef string `json:"base_ref"`
}

// Job returns what policies match on. jobID is the job's ID, or empty.
func (id *Identity) Job(jobID string) policy.Job {
	return policy.Job{
		ID:             jobID,
		RepositoryID:   id.RepositoryID,
		WorkflowRef:    id.WorkflowRef,
		JobWorkflowRef: id.JobWorkflowRef,
		EventName:      id.EventName,
	}
}

// errOwner means that the token is genuine but belongs to someone else. Any
// GitHub user can get a token for this server's audience.
var errOwner = errors.New("this server doesn't serve the repository's owner")

// Verifier checks identity tokens.
type Verifier struct {
	tokens *oidc.IDTokenVerifier
	keys   *signingKeys
	owners []string
}

// NewVerifier accepts tokens from issuer for one audience, from repositories
// that belong to one of owners, which are numeric IDs.
func NewVerifier(issuer, audience string, owners []string) (*Verifier, error) {
	if issuer == "" || audience == "" || len(owners) == 0 {
		return nil, errors.New("an issuer, an audience and an owner ID are needed")
	}
	for _, o := range owners {
		if !isID(o) {
			return nil, fmt.Errorf("owner %q isn't a numeric ID", o)
		}
	}
	keys := &signingKeys{url: strings.TrimSuffix(issuer, "/") + "/.well-known/jwks", client: &http.Client{Timeout: 10 * time.Second}}
	return &Verifier{
		keys:   keys,
		tokens: oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: audience, SupportedSigningAlgs: []string{oidc.RS256}}),
		owners: owners,
	}, nil
}

// Verify returns the job that a token identifies.
func (v *Verifier) Verify(ctx context.Context, token string) (*Identity, error) {
	var keysErr error
	t, err := v.tokens.Verify(context.WithValue(ctx, keysErrKey{}, &keysErr), token)
	if keysErr != nil {
		return nil, fmt.Errorf("%w: %w", errKeys, keysErr)
	} else if err != nil {
		return nil, err
	}
	var c struct {
		Repository        string `json:"repository"`
		WorkflowRef       string `json:"workflow_ref"`
		WorkflowSHA       string `json:"workflow_sha"`
		JobWorkflowRef    string `json:"job_workflow_ref"`
		EventName         string `json:"event_name"`
		RunnerEnvironment string `json:"runner_environment"`
		BaseRef           string `json:"base_ref"`
		CheckRunID        idText `json:"check_run_id"`
		RunID             idText `json:"run_id"`
		RunAttempt        idText `json:"run_attempt"`
		RepositoryID      idText `json:"repository_id"`
		OwnerID           idText `json:"repository_owner_id"`
	}
	if err := t.Claims(&c); err != nil {
		return nil, fmt.Errorf("reading the token's claims: %w", err)
	}
	for name, value := range map[string]idText{
		"check_run_id": c.CheckRunID, "run_id": c.RunID, "run_attempt": c.RunAttempt,
		"repository_id": c.RepositoryID, "repository_owner_id": c.OwnerID,
	} {
		if value == "" {
			return nil, fmt.Errorf("the token has no %s", name)
		}
	}
	if !repositoryName.MatchString(c.Repository) {
		return nil, errors.New("the token has no valid repository")
	}
	if !slices.Contains(v.owners, string(c.OwnerID)) {
		return nil, errOwner
	}
	return &Identity{
		CheckRunID:        string(c.CheckRunID),
		RunID:             string(c.RunID),
		RunAttempt:        string(c.RunAttempt),
		Repository:        c.Repository,
		RepositoryID:      string(c.RepositoryID),
		OwnerID:           string(c.OwnerID),
		WorkflowRef:       c.WorkflowRef,
		WorkflowSHA:       c.WorkflowSHA,
		JobWorkflowRef:    c.JobWorkflowRef,
		EventName:         c.EventName,
		RunnerEnvironment: c.RunnerEnvironment,
		BaseRef:           c.BaseRef,
	}, nil
}

// errKeys means that a token could not be checked, which says nothing about
// the token itself.
var errKeys = errors.New("GitHub's signing keys can't be read")

type keysErrKey struct{}

// signingKeys are GitHub's public keys. They are fetched again only for a key
// ID that isn't known, and not often, so that forged tokens can't cause many
// requests to GitHub.
type signingKeys struct {
	url    string
	client *http.Client

	fetching sync.Mutex // held while fetching
	tried    time.Time

	mu      sync.Mutex
	keys    jose.JSONWebKeySet
	fetched time.Time // the last success
}

const (
	minKeyInterval = 5 * time.Second
	maxKeyAge      = time.Hour
)

// VerifySignature implements oidc.KeySet.
func (k *signingKeys) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return nil, err
	}
	keys, err := k.find(ctx, jws.Signatures[0].Header.KeyID)
	if err != nil {
		// The verifier turns this error into text, so pass it on separately.
		if dst, ok := ctx.Value(keysErrKey{}).(*error); ok {
			*dst = err
		}
		return nil, err
	}
	for _, key := range keys {
		if payload, err := jws.Verify(key); err == nil {
			return payload, nil
		}
	}
	return nil, errors.New("the signature isn't GitHub's")
}

// known returns the keys with this ID, and whether they are recent.
func (k *signingKeys) known(id string) ([]jose.JSONWebKey, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.keys.Key(id), time.Since(k.fetched) < maxKeyAge
}

// find returns the keys with this ID, or none if GitHub has no such key. A
// token with a known key never waits for GitHub behind one without.
func (k *signingKeys) find(ctx context.Context, id string) ([]jose.JSONWebKey, error) {
	found, recent := k.known(id)
	if len(found) > 0 {
		if recent || !k.fetching.TryLock() {
			return found, nil
		}
	} else {
		k.fetching.Lock()
		// Another request may have fetched it in the meantime.
		found, recent = k.known(id)
	}
	defer k.fetching.Unlock()
	if len(found) > 0 && recent {
		return found, nil
	}
	err := errors.New("they were fetched moments ago")
	if time.Since(k.tried) >= minKeyInterval {
		k.tried = time.Now()
		err = k.fetch(ctx)
	}
	switch {
	case err == nil:
		found, _ = k.known(id)
	case len(found) == 0:
		return nil, err
	}
	return found, nil // if GitHub is down, a key that was good still is
}

func (k *signingKeys) fetch(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return err
	}
	res, err := k.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub returned %s", res.Status)
	}
	var keys jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&keys); err != nil {
		return err
	}
	if len(keys.Keys) == 0 {
		return errors.New("GitHub returned no keys")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keys, k.fetched = keys, time.Now()
	return nil
}

// These become part of file names and API paths.
var (
	repositoryName = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]*[A-Za-z0-9_-][A-Za-z0-9._-]*$`)
	numericID      = regexp.MustCompile(`^[0-9]{1,20}$`)
	commitID       = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
)

func isID(s string) bool { return numericID.MatchString(s) }

// idText is a numeric ID. GitHub sends most of them as text, but not all of
// its APIs do.
type idText string

func (i *idText) UnmarshalJSON(data []byte) error {
	var n json.Number
	if err := json.Unmarshal(data, &n); err != nil || !isID(n.String()) {
		return errors.New("an ID in the token isn't a number")
	}
	*i = idText(n)
	return nil
}
