package server

import (
	"bytes"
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
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/georgejenkins/musical-spork/internal/policy"
)

// GitHub calls GitHub's API as a GitHub App.
type GitHub struct {
	api    string
	appID  string
	key    *rsa.PrivateKey
	client *http.Client

	mu     sync.Mutex
	tokens map[tokenKey]installationToken
}

type tokenKey struct{ repository, permission string }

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
		api:    strings.TrimSuffix(api, "/"),
		appID:  appID,
		key:    key,
		client: &http.Client{Timeout: 15 * time.Second},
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

// statusError is an unexpected answer from GitHub.
type statusError struct {
	path string
	code int
}

func (e *statusError) Error() string { return fmt.Sprintf("GitHub returned %d for %s", e.code, e.path) }

func isStatus(err error, code int) bool {
	var s *statusError
	return errors.As(err, &s) && s.code == code
}

const maxResponse = 8 << 20

func (g *GitHub) call(ctx context.Context, method, resource, token, accept string, body any) ([]byte, error) {
	var r io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.api+resource, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "ci-guard-server")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	res, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return nil, err
	}
	p, _, _ := strings.Cut(resource, "?")
	if res.StatusCode/100 != 2 {
		return nil, &statusError{p, res.StatusCode}
	}
	if len(data) > maxResponse {
		return nil, fmt.Errorf("GitHub's answer for %s is too large", p)
	}
	return data, nil
}

const jsonType = "application/vnd.github+json"

// errNoAccess means that the App isn't installed on a repository.
var errNoAccess = errors.New("the GitHub App has no access to the repository")

// token returns a token for one repository with one read permission.
func (g *GitHub) token(ctx context.Context, repository, permission string) (string, error) {
	key := tokenKey{repository, permission}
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
	data, err := g.call(ctx, http.MethodGet, "/repos/"+repository+"/installation", app, jsonType, nil)
	if isStatus(err, http.StatusNotFound) {
		return "", fmt.Errorf("%w %s", errNoAccess, repository)
	} else if err != nil {
		return "", err
	}
	var inst struct{ ID int64 }
	if err := json.Unmarshal(data, &inst); err != nil {
		return "", err
	}
	_, name, _ := strings.Cut(repository, "/")
	data, err = g.call(ctx, http.MethodPost, "/app/installations/"+strconv.FormatInt(inst.ID, 10)+"/access_tokens", app, jsonType, map[string]any{
		"repositories": []string{name},
		"permissions":  map[string]string{permission: "read"},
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

// ConfirmJob checks with GitHub that the job in a token is running now.
func (g *GitHub) ConfirmJob(ctx context.Context, id *Identity) error {
	token, err := g.token(ctx, id.Repository, "actions")
	if err != nil {
		return err
	}
	data, err := g.call(ctx, http.MethodGet, "/repos/"+id.Repository+"/actions/jobs/"+id.CheckRunID, token, jsonType, nil)
	if isStatus(err, http.StatusNotFound) {
		return errNotStarted
	} else if err != nil {
		return err
	}
	var job struct {
		ID         json.Number `json:"id"`
		RunID      json.Number `json:"run_id"`
		RunAttempt json.Number `json:"run_attempt"`
		Status     string      `json:"status"`
	}
	if err := json.Unmarshal(data, &job); err != nil {
		return err
	}
	switch {
	case job.ID.String() != id.CheckRunID || job.RunID.String() != id.RunID || job.RunAttempt.String() != id.RunAttempt:
		return fmt.Errorf("%w: GitHub's record of it differs from the token", errNotRunning)
	case job.Status == "completed":
		return fmt.Errorf("%w: it has finished", errNotRunning)
	case job.Status != "in_progress":
		return errNotStarted
	}
	return nil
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
	ref := "HEAD"
	if base != "" {
		ref = "heads/" + base
	}
	data, err := g.call(ctx, http.MethodGet, "/repos/"+repository+"/commits/"+escapePath(ref), token, "application/vnd.github.sha", nil)
	if err != nil {
		return nil, "", err
	}
	commit = strings.TrimSpace(string(data))
	file, err = g.call(ctx, http.MethodGet, "/repos/"+repository+"/contents/"+policy.LocalFile+"?ref="+url.QueryEscape(commit), token, "application/vnd.github.raw+json", nil)
	if isStatus(err, http.StatusNotFound) {
		return nil, commit, nil
	}
	return file, commit, err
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
	base := "/repos/" + r.Repository
	data, err := r.GitHub.call(ctx, http.MethodGet, base+"/commits/HEAD", token, "application/vnd.github.sha", nil)
	if err != nil {
		return nil, err
	}
	// Read everything at one commit, so that a push can't mix two versions.
	commit := strings.TrimSpace(string(data))
	if commit == have {
		return nil, nil
	}
	contents := func(name string) string {
		return base + "/contents/" + escapePath(name) + "?ref=" + url.QueryEscape(commit)
	}
	data, err = r.GitHub.call(ctx, http.MethodGet, contents(r.Folder), token, jsonType, nil)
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
		data, err := r.GitHub.call(ctx, http.MethodGet, contents(path.Join(r.Folder, e.Name)), token, "application/vnd.github.raw+json", nil)
		if err != nil {
			return nil, err
		}
		files.Data[e.Name] = string(data)
	}
	return files, nil
}

func escapePath(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	return strings.Join(parts, "/")
}
