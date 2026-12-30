package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/georgejenkins/musical-spork/internal/api"
	"github.com/georgejenkins/musical-spork/internal/monitor"
	"github.com/georgejenkins/musical-spork/internal/policy"
	"github.com/georgejenkins/musical-spork/internal/resolver"
)

// Identity is what the action passes to the agent to get the job's policy.
type Identity struct {
	// Server is the policy server's address, from the action's own release.
	Server string `json:"server"`
	// Token is the job's identity token, or empty if the job can't have one.
	Token string `json:"token"`
	// Error says why a token that should be available isn't.
	Error string `json:"error"`
}

// identityFile hands the identity from the installer to the service. Only root
// can read it, and the service deletes it.
const identityFile = RunDir + "/identity.json"

const (
	bindLimit   = 60 * time.Second
	maxResponse = 1 << 20
)

// boundPolicy is the outcome of asking for a policy.
type boundPolicy struct {
	// policy is nil if the job has none.
	policy *policy.Effective
	report monitor.ReportPolicy
	// problem says what went wrong, or is empty.
	problem string
}

func takeIdentity(file string) (*Identity, error) {
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if err := os.Remove(file); err != nil {
		return nil, err
	}
	id := new(Identity)
	return id, json.Unmarshal(data, id)
}

func writeIdentity(id *Identity) error {
	data, err := json.Marshal(id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(identityFile), 0o755); err != nil {
		return err
	}
	os.Remove(identityFile)
	return os.WriteFile(identityFile, data, 0o600)
}

// getPolicy asks the policy server for the job's policy.
func getPolicy(ctx context.Context, id *Identity, client *http.Client, limit time.Duration) (*boundPolicy, ed25519.PrivateKey) {
	none := func(reason string) *boundPolicy {
		return &boundPolicy{problem: "This job has no policy: " + reason + "."}
	}
	switch {
	case id == nil || id.Server == "":
		return &boundPolicy{}, nil
	case id.Error != "":
		return none(id.Error), nil
	case id.Token == "":
		p := policy.StrictDefault()
		return &boundPolicy{policy: &p, report: monitor.ReportPolicy{
			Mode:   p.Mode,
			Reason: "This job can't get an identity token. It needs the id-token: write permission, which GitHub doesn't give to pull requests from forks.",
		}}, nil
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return none(err.Error()), nil
	}
	key := base64.StdEncoding.EncodeToString(public)
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var res *api.BindResponse
	for wait := time.Second; ; wait = min(2*wait, 10*time.Second) {
		var again bool
		if res, again, err = bind(ctx, client, id, key); err == nil {
			break
		}
		if !again {
			return none(err.Error()), nil
		}
		select {
		case <-ctx.Done():
			return none(err.Error()), nil
		case <-time.After(wait):
		}
	}
	b := &boundPolicy{policy: &res.Policy, report: monitor.ReportPolicy{Name: res.Name, Version: res.Version, Mode: res.Policy.Mode}}
	if res.Name == "" {
		b.report.Reason = "No central policy matches this job."
	}
	if res.Key != key {
		// The policy still holds, because the server never changes it.
		b.problem = "Something else in this job asked the policy server for the policy before the agent did."
	}
	return b, private
}

// bind makes one request. again reports whether another try could work.
func bind(ctx context.Context, client *http.Client, id *Identity, key string) (res *api.BindResponse, again bool, err error) {
	u, err := url.Parse(id.Server)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, false, errors.New("the policy server's address must start with https://")
	}
	body, err := json.Marshal(api.BindRequest{Key: key})
	if err != nil {
		return nil, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.JoinPath(api.BindPath).String(), bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+id.Token)
	req.Header.Set("Content-Type", "application/json")
	r, err := client.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("the policy server can't be reached: %w", errors.Unwrap(err))
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxResponse))
	if err != nil {
		return nil, true, fmt.Errorf("the policy server's answer was cut off: %w", err)
	}
	if r.StatusCode != http.StatusOK {
		var e api.ErrorResponse
		if json.Unmarshal(data, &e) != nil || e.Error == "" {
			// Something in front of the server answered instead.
			return nil, r.StatusCode >= 500, fmt.Errorf("the policy server returned %s", r.Status)
		}
		return nil, e.Retry, fmt.Errorf("the policy server refused: %s", e.Error)
	}
	res = new(api.BindResponse)
	if err := json.Unmarshal(data, res); err != nil || res.Key == "" || res.Policy.Mode == "" {
		return nil, false, errors.New("the policy server's answer isn't a policy")
	}
	return res, false, nil
}

// bindClient doesn't follow redirects, which would send the token elsewhere,
// and its own DNS lookups aren't recorded.
func bindClient() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{DialContext: resolver.Dialer().DialContext, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
