package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/georgejenkins/ci-guard/internal/github"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

// GitHub calls GitHub's API as a GitHub App.
type GitHub struct {
	github.Client
	appID string
	key   *rsa.PrivateKey

	mu     sync.Mutex
	tokens map[tokenKey]installationToken
}

type tokenKey struct{ repository, permission, access string }

type installationToken struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// NewGitHub returns a client for the App with this ID and PEM private key.
func NewGitHub(api, appID string, pemKey []byte) (*GitHub, error) {
	block, _ := pem.Decode(pemKey)
	if block == nil {
		return nil, errors.New("the App's private key isn't in PEM format")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("the App's private key can't be read")
		}
		var ok bool
		if key, ok = k.(*rsa.PrivateKey); !ok {
			return nil, errors.New("the App's private key isn't an RSA key")
		}
	}
	return &GitHub{
		Client: github.Client{API: strings.TrimSuffix(api, "/"), HTTP: &http.Client{Timeout: 15 * time.Second}, UserAgent: "ci-guard-server"},
		appID:  appID,
		key:    key,
		tokens: make(map[tokenKey]installationToken),
	}, nil
}

// appToken identifies the App itself for a few minutes.
func (g *GitHub) appToken(now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	claims, err := json.Marshal(map[string]any{
		"iss": g.appID,
		"iat": now.Add(-time.Minute).Unix(), // allows for clock differences
		"exp": now.Add(8 * time.Minute).Unix(),
	})
	if err != nil {
		return "", err
	}
	text := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(text))
	sig, err := rsa.SignPKCS1v15(rand.Reader, g.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return text + "." + enc.EncodeToString(sig), nil
}

// errNoAccess means that the App isn't installed on a repository.
var errNoAccess = errors.New("the GitHub App has no access to the repository")

// token returns a token for one repository with one read permission.
func (g *GitHub) token(ctx context.Context, repository, permission string) (string, error) {
	return g.tokenFor(ctx, tokenKey{repository, permission, "read"})
}

func (g *GitHub) tokenFor(ctx context.Context, key tokenKey) (string, error) {
	repository := key.repository
	g.mu.Lock()
	t := g.tokens[key]
	g.mu.Unlock()
	if time.Until(t.ExpiresAt) > 5*time.Minute {
		return t.Token, nil
	}

	app, err := g.appToken(time.Now())
	if err != nil {
		return "", err
	}
	data, err := g.Call(ctx, http.MethodGet, "/repos/"+repository+"/installation", app, github.JSON, nil)
	if github.IsStatus(err, http.StatusNotFound) {
		return "", fmt.Errorf("%w %s", errNoAccess, repository)
	} else if err != nil {
		return "", err
	}
	var inst struct{ ID int64 }
	if err := json.Unmarshal(data, &inst); err != nil {
		return "", err
	}
	_, name, _ := strings.Cut(repository, "/")
	data, err = g.Call(ctx, http.MethodPost, "/app/installations/"+strconv.FormatInt(inst.ID, 10)+"/access_tokens", app, github.JSON, map[string]any{
		"repositories": []string{name},
		"permissions":  map[string]string{key.permission: key.access},
	})
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(data, &t); err != nil || t.Token == "" {
		return "", errors.New("GitHub returned no installation token")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, old := range g.tokens {
		if time.Now().After(old.ExpiresAt) {
			delete(g.tokens, k)
		}
	}
	g.tokens[key] = t
	return t.Token, nil
}

// errNotRunning means that a job can't get a policy, now or later.
var errNotRunning = errors.New("the job isn't running")

// errNotStarted means that GitHub doesn't show the job as running yet.
var errNotStarted = errors.New("GitHub doesn't show the job as running yet")

// job is GitHub's record of a job.
type job struct {
	ID         json.Number `json:"id"`
	RunID      json.Number `json:"run_id"`
	RunAttempt json.Number `json:"run_attempt"`
	Status     string      `json:"status"`
}

func (g *GitHub) job(ctx context.Context, repository, id string) (*job, error) {
	token, err := g.token(ctx, repository, "actions")
	if err != nil {
		return nil, err
	}
	data, err := g.Call(ctx, http.MethodGet, "/repos/"+repository+"/actions/jobs/"+id, token, github.JSON, nil)
	if err != nil {
		return nil, err
	}
	j := new(job)
	return j, json.Unmarshal(data, j)
}

// ConfirmJob checks with GitHub that the job in a token is running now.
func (g *GitHub) ConfirmJob(ctx context.Context, id *Identity) error {
	j, err := g.job(ctx, id.Repository, id.CheckRunID)
	if github.IsStatus(err, http.StatusNotFound) {
		return errNotStarted
	} else if err != nil {
		return err
	}
	switch {
	case j.ID.String() != id.CheckRunID || j.RunID.String() != id.RunID || j.RunAttempt.String() != id.RunAttempt:
		return fmt.Errorf("%w: GitHub's record of it differs from the token", errNotRunning)
	case j.Status == "completed":
		return fmt.Errorf("%w: it has finished", errNotRunning)
	case j.Status != "in_progress":
		return errNotStarted
	}
	return nil
}

// Running reports whether a job that has started is still running.
func (g *GitHub) Running(ctx context.Context, ref jobRef) (bool, error) {
	j, err := g.job(ctx, ref.Repository, ref.ID)
	if github.IsStatus(err, http.StatusNotFound) {
		return false, nil // someone deleted the run
	} else if err != nil {
		return false, err
	}
	return j.Status != "completed", nil
}

// Run returns GitHub's record of a job's workflow run.
func (g *GitHub) Run(ctx context.Context, ref jobRef) (*run, error) {
	token, err := g.token(ctx, ref.Repository, "actions")
	if err != nil {
		return nil, err
	}
	data, err := g.Call(ctx, http.MethodGet, "/repos/"+ref.Repository+"/actions/runs/"+ref.RunID, token, github.JSON, nil)
	if err != nil {
		return nil, err
	}
	r := new(run)
	return r, json.Unmarshal(data, r)
}

// CancelRun stops a job's whole workflow run. GitHub can't stop a single job.
// With force, steps that always run are stopped too.
func (g *GitHub) CancelRun(ctx context.Context, ref jobRef, force bool) error {
	token, err := g.tokenFor(ctx, tokenKey{ref.Repository, "actions", "write"})
	if err != nil {
		return err
	}
	how := "/cancel"
	if force {
		how = "/force-cancel"
	}
	_, err = g.Call(ctx, http.MethodPost, "/repos/"+ref.Repository+"/actions/runs/"+ref.RunID+how, token, github.JSON, nil)
	if github.IsStatus(err, http.StatusConflict) {
		return nil // it is over already
	}
	return err
}

// File returns a file of a repository at a commit.
func (g *GitHub) File(ctx context.Context, repository, name, commit string) ([]byte, error) {
	token, err := g.token(ctx, repository, "contents")
	if err != nil {
		return nil, err
	}
	return g.Client.File(ctx, token, repository, name, commit)
}

// LocalPolicy returns a repository's own policy file and the commit it is from.
// The file is nil if there is none. base is a branch, or empty for the default
// branch.
func (g *GitHub) LocalPolicy(ctx context.Context, repository, base string) (file []byte, commit string, err error) {
	// This also makes sure that the App can see the repository. GitHub's answer
	// for one that it can't see is the same as for a missing file.
	token, err := g.token(ctx, repository, "contents")
	if err != nil {
		return nil, "", err
	}
	return g.Client.LocalPolicy(ctx, token, repository, base)
}

// Repo reads central policies from a folder in a GitHub repository, on its
// default branch.
type Repo struct {
	GitHub     *GitHub
	Repository string
	Folder     string
}

// maxFolder is the most files that GitHub lists for one folder.
const maxFolder = 1000

// Load implements Source.
func (r *Repo) Load(ctx context.Context, have string) (*Files, error) {
	token, err := r.GitHub.token(ctx, r.Repository, "contents")
	if err != nil {
		return nil, err
	}
	// Read everything at one commit, so that a push can't mix two versions.
	commit, err := r.GitHub.Commit(ctx, token, r.Repository, "")
	if err != nil {
		return nil, err
	}
	if commit == have {
		return nil, nil
	}
	data, err := r.GitHub.Call(ctx, http.MethodGet, github.Contents(r.Repository, r.Folder, commit), token, github.JSON, nil)
	if err != nil {
		return nil, err
	}
	var entries []struct {
		Name string `json:"name"`
		Type string `json:"type"`
		Size int    `json:"size"`
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("%s isn't a folder in %s", r.Folder, r.Repository)
	}
	if len(entries) >= maxFolder {
		return nil, fmt.Errorf("%s has %d files or more, which is more than GitHub lists", r.Folder, maxFolder)
	}
	files := &Files{Version: commit, Data: make(map[string]string)}
	for _, e := range entries {
		if e.Type != "file" || !isPolicyFile(e.Name) {
			continue
		}
		if e.Size > policy.MaxFileSize {
			return nil, fmt.Errorf("%s is too large", e.Name)
		}
		data, err := r.GitHub.Call(ctx, http.MethodGet, github.Contents(r.Repository, path.Join(r.Folder, e.Name), commit), token, github.Raw, nil)
		if err != nil {
			return nil, err
		}
		files.Data[e.Name] = string(data)
	}
	return files, nil
}
