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
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
	"github.com/georgejenkins/ci-guard/internal/github"
	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/netfilter"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/resolver"
)

// Setup is what the action passes to the agent, before the job's first step. The
// parts that a workflow must not choose come from the action's own release.
type Setup struct {
	// Server is the policy server's address, or empty if there is none.
	Server string `json:"server"`
	// Ticket is what the workflow's guard job got for this job, or empty.
	// CheckRunID and RunAttempt are the job's numbers, which go with it.
	Ticket     string `json:"ticket"`
	CheckRunID string `json:"check_run_id"`
	RunAttempt string `json:"run_attempt"`
	// Token is the job's own identity token, or empty if the job has a ticket or
	// can't have a token.
	Token string `json:"token"`
	// Error says why a token that should be available isn't.
	Error string `json:"error"`
	// Standalone means that Maximum caps the repository's own policy, and that
	// jobs of a repository without one get the strict default. There is no
	// policy server then.
	Standalone bool   `json:"standalone"`
	Maximum    string `json:"maximum"` // a policy file
	// Settings is a settings file for jobs that the policy server can't know.
	Settings string `json:"settings"`
	// Firewall means that jobs in enforce mode must also use GitHub's own
	// firewall, with rules that match the policy. Commit has those rules.
	Firewall bool   `json:"github_firewall"`
	Commit   string `json:"commit"`
	// Repository is owner/name, and GitHubToken the job's own token.
	Repository  string `json:"repository"`
	GitHubToken string `json:"github_token"`
	// WorkflowRef says which workflow this is, as in the identity token, and Job
	// is the job's ID in it.
	WorkflowRef string `json:"workflow_ref"`
	Job         string `json:"job"`
	// Workspace is the folder on the VM that the job builds in.
	Workspace string `json:"workspace"`
	// Installer is the process that waits for the agent. The action doesn't set
	// it.
	Installer int `json:"installer"`
}

// setupFile hands the setup from the installer to the service. Only root can
// read it, and the service deletes it.
const setupFile = RunDir + "/setup.json"

const (
	bindLimit   = 60 * time.Second
	maxResponse = 1 << 20
)

// jobPolicy is a job's policy and where it came from.
type jobPolicy struct {
	// policy is nil if the job has none.
	policy *policy.Effective
	report monitor.ReportPolicy
	// problem says what went wrong although the policy holds, or is empty.
	problem string
}

func takeSetup(file string) (*Setup, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(file); err != nil {
		return nil, err
	}
	s := new(Setup)
	return s, json.Unmarshal(data, s)
}

func writeSetup(s *Setup) error {
	s.Installer = os.Getpid()
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(setupFile), 0o755); err != nil {
		return err
	}
	os.Remove(setupFile)
	return os.WriteFile(setupFile, data, 0o600)
}

// binder finds out which policy applies to the job.
type binder struct {
	setup  *Setup
	client *http.Client // for the policy server
	github *github.Client
	limit  time.Duration
	// key is the private half of the key that the job's policy is bound to.
	// It is nil if no policy server was used.
	key ed25519.PrivateKey
	job string // what the policy server calls the job
}

func newBinder(s *Setup) *binder {
	return &binder{
		setup: s, client: bindClient(), limit: bindLimit,
		github: &github.Client{API: github.API, HTTP: bindClient(), UserAgent: "ci-guard-agent"},
	}
}

var (
	repositoryName = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	commitID       = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
)

// policy returns the job's policy. An error means that the job should have one,
// or could, but it isn't known.
func (b *binder) policy(ctx context.Context) (*jobPolicy, error) {
	s := b.setup
	settings := new(policy.Settings)
	if s.Settings != "" {
		var problems []policy.Problem
		if settings, problems = policy.ParseSettings([]byte(s.Settings)); settings == nil {
			return nil, policy.Invalid("settings.yml in the action's release", problems)
		}
	}
	if !repositoryName.MatchString(s.Repository) {
		return nil, errors.New("the action didn't say which repository this is")
	}
	ctx, cancel := context.WithTimeout(ctx, b.limit)
	defer cancel()
	var j *jobPolicy
	var err error
	switch {
	case s.Server == "":
		j, err = b.repository(ctx, settings)
	case s.Error != "":
		err = errors.New(s.Error)
	case s.Ticket == "" && s.Token == "":
		j = b.unlisted(settings, "This job has no ticket from its workflow's guard job. Pull requests from forks can't get one.")
	default:
		j, err = b.server(ctx)
	}
	if err != nil || j.policy == nil {
		return j, err
	}
	b.adjust(j)
	return j, errors.Join(b.checkFirewall(ctx, j), b.addStorage(ctx, j))
}

// checkFirewall makes sure that the rules for GitHub's own firewall don't allow
// more than the policy. Anyone who can start a workflow can change them.
func (b *binder) checkFirewall(ctx context.Context, j *jobPolicy) error {
	s := b.setup
	if !s.Firewall || j.policy.Mode != policy.ModeEnforce {
		return nil
	}
	if !commitID.MatchString(s.Commit) {
		return errors.New("the action didn't say which commit this workflow is from")
	}
	var file []byte
	err := retry(ctx, func() (again bool, err error) {
		file, err = b.github.File(ctx, s.GitHubToken, s.Repository, policy.FirewallFile, s.Commit)
		var status *github.StatusError
		return !errors.As(err, &status) || status.Code >= 500, err
	})
	if err != nil {
		return fmt.Errorf("the rules for GitHub's firewall can't be read, so it may allow everything. The job needs %s and the contents: read permission: %w", policy.FirewallFile, err)
	}
	var servers []string
	if u, err := url.Parse(s.Server); err == nil && u.Hostname() != "" {
		servers = append(servers, u.Hostname())
	}
	if err := j.policy.CheckFirewall(file, servers...); err != nil {
		return fmt.Errorf("%s at commit %.12s doesn't match the policy: %s", policy.FirewallFile, s.Commit, strings.ReplaceAll(err.Error(), "\n", "; "))
	}
	return nil
}

func (b *binder) unlisted(s *policy.Settings, why string) *jobPolicy {
	e, when := s.Unlisted(time.Now())
	e = e.WithRepository(b.setup.Repository)
	s.Apply(&e)
	return &jobPolicy{policy: &e, report: monitor.ReportPolicy{Mode: e.Mode, Reason: strings.TrimSpace(why + " " + when)}}
}

// adjust says so if the policy lets steps switch the rules off.
func (b *binder) adjust(j *jobPolicy) {
	var allows []string
	if j.policy.Sudo {
		allows = append(allows, "sudo")
	}
	if j.policy.Docker == policy.DockerFull {
		allows = append(allows, "docker: full")
	}
	if j.policy.Mode == policy.ModeEnforce && len(allows) > 0 {
		j.report.Advisory = "This policy allows " + strings.Join(allows, " and ") + ", so any step can switch the rules off."
	}
}

// addStorage allows the storage accounts that GitHub keeps logs and artifacts
// in. Without them, a job in enforce mode couldn't upload any.
func (b *binder) addStorage(ctx context.Context, j *jobPolicy) error {
	var hosts []string
	err := retry(ctx, func() (again bool, err error) {
		hosts, err = b.github.Storage(ctx, b.setup.GitHubToken)
		return true, err
	})
	switch {
	case err == nil:
		j.policy.RunnerHosts = hosts
	case j.policy.Mode == policy.ModeEnforce:
		return fmt.Errorf("the names of GitHub's storage accounts can't be read: %w", err)
	default:
		j.problem = "The names of GitHub's storage accounts could not be read, so uploads show as outside the policy."
	}
	return nil
}

// retry repeats f until it works, says that another try can't, or time is up.
func retry(ctx context.Context, f func() (again bool, err error)) error {
	for wait := time.Second; ; wait = min(2*wait, 10*time.Second) {
		again, err := f()
		if err == nil || !again {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
	}
}

// repository reads the repository's own policy. In standalone mode it caps it.
// Otherwise nothing does, and a repository without one gets no policy.
func (b *binder) repository(ctx context.Context, settings *policy.Settings) (*jobPolicy, error) {
	s := b.setup
	var maximum *policy.Policy
	if s.Standalone {
		var problems []policy.Problem
		if maximum, problems = policy.Parse([]byte(s.Maximum), policy.Maximum); maximum == nil {
			return nil, policy.Invalid("maximum-policy.yml in the action's release", problems)
		}
	}
	var file []byte
	var commit string
	err := retry(ctx, func() (again bool, err error) {
		// Always from the default branch. Anyone who can push a branch can
		// choose it as the base of a pull request.
		file, commit, err = b.github.LocalPolicy(ctx, s.GitHubToken, s.Repository, "")
		var status *github.StatusError
		return !errors.As(err, &status) || status.Code >= 500, err
	})
	// The job can't go on without a policy then, or using up the API's rate limit
	// would switch off the policy of later jobs.
	var status *github.StatusError
	if errors.As(err, &status) && status.Code < 500 && !status.Limited {
		return nil, fmt.Errorf("whether this repository has a policy of its own can't be read. The job needs the contents: read permission: %w", err)
	} else if err != nil {
		return nil, fmt.Errorf("whether this repository has a policy of its own can't be read: %w", err)
	}
	if file == nil && maximum == nil {
		return new(jobPolicy), nil
	} else if file == nil {
		return b.unlisted(settings, "This repository has no "+policy.LocalFile+" on its default branch."), nil
	}
	local, problems := policy.Parse(file, policy.Local)
	if local == nil {
		return nil, policy.Invalid(fmt.Sprintf("%s at commit %.12s", policy.LocalFile, commit), problems)
	}
	if len(local.Jobs) > 0 && s.Job == "" {
		return nil, fmt.Errorf("%s has rules for single jobs, but the action didn't say which job this is", policy.LocalFile)
	}
	local, entry := local.ForJob(policy.WorkflowFile(s.Repository, s.WorkflowRef), s.Job)
	top := maximum
	if top == nil {
		top = local
	}
	e := policy.Resolve(top).WithRepository(s.Repository)
	settings.Apply(&e)
	var notApplied []string
	if maximum != nil {
		e, notApplied = policy.Merge(e, local)
	}
	return &jobPolicy{policy: &e, report: monitor.ReportPolicy{Name: policy.LocalFile, Version: commit, Mode: e.Mode, Entry: entry, NotApplied: notApplied}}, nil
}

// server asks the policy server for the job's policy.
func (b *binder) server(ctx context.Context) (*jobPolicy, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(public)
	var res *api.BindResponse
	if err := retry(ctx, func() (again bool, err error) {
		res, again, err = bind(ctx, b.client, b.setup, key)
		return again, err
	}); err != nil {
		return nil, err
	}
	b.key, b.job = private, res.Job
	j := &jobPolicy{policy: &res.Policy, report: monitor.ReportPolicy{
		Name: res.Name, Version: res.Version, Mode: res.Policy.Mode, Reason: res.Reason, Local: res.Local, Entry: res.Entry, NotApplied: res.NotApplied,
	}}
	if res.Key != key {
		// The policy still holds, because the server never changes it.
		j.problem = "Something else in this job asked the policy server for the policy before the agent did."
	}
	return j, nil
}

// bind makes one request. again reports whether another try could work.
func bind(ctx context.Context, client *http.Client, id *Setup, key string) (res *api.BindResponse, again bool, err error) {
	u, err := url.Parse(id.Server)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, false, errors.New("the policy server's address must start with https://")
	}
	ask, authorization := api.BindRequest{Key: key}, "Bearer "+id.Token
	if id.Ticket != "" {
		ask.CheckRunID, ask.RunAttempt = id.CheckRunID, id.RunAttempt
		authorization = api.TicketScheme + " " + id.Ticket
	}
	body, err := json.Marshal(ask)
	if err != nil {
		return nil, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.JoinPath(api.BindPath).String(), bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", authorization)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(api.RulesHeader, strconv.Itoa(api.Rules))
	req.Header.Set(api.JobHeader, id.Job)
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
		Transport:     &http.Transport{DialContext: netfilter.Dialer(resolver.SystemServers().Replace).DialContext, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
