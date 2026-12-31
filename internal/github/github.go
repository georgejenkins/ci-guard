// Package github reads from GitHub's API.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

// API is the address of GitHub's API.
const API = "https://api.github.com"

// The kinds of answer that callers ask for.
const (
	JSON = "application/vnd.github+json"
	SHA  = "application/vnd.github.sha"
	Raw  = "application/vnd.github.raw+json"
)

const maxResponse = 8 << 20

// Client calls GitHub's API.
type Client struct {
	API       string // without a slash at the end
	HTTP      *http.Client
	UserAgent string
}

// StatusError is an unexpected answer from GitHub.
type StatusError struct {
	Path string
	Code int
	// Limited means that the token has no requests left for now.
	Limited bool
}

func (e *StatusError) Error() string {
	limited := ""
	if e.Limited {
		limited = ", because its limit for requests is used up"
	}
	return fmt.Sprintf("GitHub returned %d for %s%s", e.Code, e.Path, limited)
}

// IsStatus reports whether err is an answer from GitHub with this code.
func IsStatus(err error, code int) bool {
	var s *StatusError
	return errors.As(err, &s) && s.Code == code
}

// Call makes one request. token may be empty, and body nil.
func (c *Client) Call(ctx context.Context, method, resource, token, accept string, body any) ([]byte, error) {
	var r io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.API+resource, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	res, err := c.HTTP.Do(req)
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
		return nil, &StatusError{p, res.StatusCode, res.Header.Get("X-RateLimit-Remaining") == "0"}
	}
	if len(data) > maxResponse {
		return nil, fmt.Errorf("GitHub's answer for %s is too large", p)
	}
	return data, nil
}

// Commit returns the commit at the end of a branch, or of the default branch if
// it is empty.
func (c *Client) Commit(ctx context.Context, token, repository, branch string) (string, error) {
	ref := "HEAD"
	if branch != "" {
		ref = "heads/" + branch
	}
	data, err := c.Call(ctx, http.MethodGet, "/repos/"+repository+"/commits/"+EscapePath(ref), token, SHA, nil)
	return strings.TrimSpace(string(data)), err
}

// Contents is the resource for a file or folder at a commit.
func Contents(repository, name, commit string) string {
	return "/repos/" + repository + "/contents/" + EscapePath(name) + "?ref=" + url.QueryEscape(commit)
}

// LocalPolicy returns a repository's own policy file and the commit it is from.
// The file is nil if there is none. branch is empty for the default branch.
//
// The token must be known to give access to the repository's contents. GitHub's
// answer without access is the same as for a missing file.
func (c *Client) LocalPolicy(ctx context.Context, token, repository, branch string) (file []byte, commit string, err error) {
	if commit, err = c.Commit(ctx, token, repository, branch); err != nil {
		return nil, "", err
	}
	file, err = c.File(ctx, token, repository, policy.LocalFile, commit)
	if IsStatus(err, http.StatusNotFound) {
		return nil, commit, nil
	}
	return file, commit, err
}

// File returns a file of a repository at a commit.
func (c *Client) File(ctx context.Context, token, repository, name, commit string) ([]byte, error) {
	return c.Call(ctx, http.MethodGet, Contents(repository, name, commit), token, Raw, nil)
}

// storageDomain holds the storage accounts of all of Azure's customers, so only
// full names in it are of use.
const storageDomain = ".blob.core.windows.net"

// Storage returns the names of the storage accounts that GitHub Actions keeps
// logs, caches and artifacts in.
func (c *Client) Storage(ctx context.Context, token string) ([]string, error) {
	data, err := c.Call(ctx, http.MethodGet, "/meta", token, JSON, nil)
	if err != nil {
		return nil, err
	}
	var meta struct {
		Domains struct {
			Actions []string `json:"actions"`
			Inbound struct {
				Full []string `json:"full_domains"`
			} `json:"actions_inbound"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("reading GitHub's list of domains: %w", err)
	}
	var hosts []string
	for _, h := range slices.Concat(meta.Domains.Inbound.Full, meta.Domains.Actions) {
		h = strings.ToLower(h)
		account, ok := strings.CutSuffix(h, storageDomain)
		if ok && account != "" && !strings.ContainsAny(account, "*.") && !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		return nil, errors.New("GitHub's list of domains has no storage accounts")
	}
	slices.Sort(hosts)
	return hosts, nil
}

// EscapePath escapes each part of a path.
func EscapePath(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	return strings.Join(parts, "/")
}
