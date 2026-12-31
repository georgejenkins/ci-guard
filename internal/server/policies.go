package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

// Files are the central policy files at one version.
type Files struct {
	Version string            `json:"version"`
	Data    map[string]string `json:"data"`
}

// Source is where central policies are kept.
type Source interface {
	// Load returns the current files, or nil if have is still current.
	Load(ctx context.Context, have string) (*Files, error)
}

// Central is one central policy.
type Central struct {
	Name string
	File *policy.Policy
}

// Set holds every central policy at one version. No job matches two of them.
type Set struct {
	Version  string
	Policies []Central
	Settings policy.Settings
}

// ParseSet reads a set of policy files. It refuses all of them if any is
// invalid, or if one job could match two.
func ParseSet(files *Files) (*Set, error) {
	set := &Set{Version: files.Version}
	var errs []error
	check := func(name string, problems []policy.Problem) {
		for _, pr := range problems {
			if !pr.Warning {
				errs = append(errs, fmt.Errorf("%s:%s", name, pr))
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(files.Data)) {
		if name == policy.SettingsFile {
			s, problems := policy.ParseSettings([]byte(files.Data[name]))
			check(name, problems)
			if s != nil {
				set.Settings = *s
			}
			continue
		}
		p, problems := policy.Parse([]byte(files.Data[name]), policy.Central)
		check(name, problems)
		if p == nil {
			continue
		}
		for _, o := range set.Policies {
			if o.File.Match.Overlaps(p.Match) {
				errs = append(errs, fmt.Errorf("%s and %s could both match the same job", o.Name, name))
			}
		}
		set.Policies = append(set.Policies, Central{Name: name, File: p})
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if len(set.Policies) == 0 {
		return nil, errors.New("there are no policy files")
	}
	return set, nil
}

// Find returns the policy for a job, or nil if none matches.
func (s *Set) Find(j policy.Job) *Central {
	for i := range s.Policies {
		if s.Policies[i].File.Match.Matches(j) {
			return &s.Policies[i]
		}
	}
	return nil
}

// Candidates returns the policies that match some job of j's workflow.
func (s *Set) Candidates(j policy.Job) (list []*Central) {
	for i := range s.Policies {
		if s.Policies[i].File.Match.CouldMatch(j) {
			list = append(list, &s.Policies[i])
		}
	}
	return list
}

// Covers reports whether a policy is for jobs of a repository.
func (s *Set) Covers(repositoryID string) bool {
	return slices.ContainsFunc(s.Policies, func(c Central) bool {
		return c.File.Match.RepositoryID == "" || c.File.Match.RepositoryID == repositoryID
	})
}

// For returns the central policy for a job in repository, which is owner/name.
// c is nil and reason is set if the strict default applies.
func (s *Set) For(j policy.Job, repository string, now time.Time) (c *Central, e policy.Effective, reason string) {
	if c = s.Find(j); c != nil {
		e = policy.Resolve(c.File)
	} else {
		e, reason = s.Settings.Unlisted(now)
		reason = strings.TrimSpace("No central policy matches this job. " + reason)
	}
	e = e.WithRepository(repository)
	s.Settings.Apply(&e)
	return c, e, reason
}

// Policies keeps the last good set of central policies.
type Policies struct {
	source Source
	cache  string // a copy of the last good files, for when source is down
	log    *slog.Logger
	set    atomic.Pointer[Set]
	failed string // the version that was refused, to report it only once
}

// OpenPolicies loads the central policies. If that fails, it falls back to the
// last good set, which it keeps in the file cache.
func OpenPolicies(ctx context.Context, source Source, cache string, log *slog.Logger) (*Policies, error) {
	p := &Policies{source: source, cache: cache, log: log}
	err := p.Refresh(ctx)
	if err == nil {
		return p, nil
	}
	data, readErr := os.ReadFile(cache)
	if readErr != nil {
		return nil, fmt.Errorf("loading central policies: %w", err)
	}
	var files Files
	if json.Unmarshal(data, &files) != nil {
		return nil, fmt.Errorf("loading central policies: %w", err)
	}
	set, parseErr := ParseSet(&files)
	if parseErr != nil {
		return nil, fmt.Errorf("loading central policies: %w", err)
	}
	log.Error("central policies could not be loaded; using the last good set", "version", set.Version, "error", err)
	p.set.Store(set)
	return p, nil
}

// Current returns the set in use.
func (p *Policies) Current() *Set { return p.set.Load() }

// Refresh loads the policies again. On an error the current set stays.
func (p *Policies) Refresh(ctx context.Context) error {
	have := p.failed
	if set := p.set.Load(); set != nil && have == "" {
		have = set.Version
	}
	files, err := p.source.Load(ctx, have)
	if err != nil || files == nil {
		return err
	}
	set, err := ParseSet(files)
	if err != nil {
		p.failed = files.Version
		return fmt.Errorf("version %s was refused: %w", files.Version, err)
	}
	p.failed = ""
	p.set.Store(set)
	p.log.Info("central policies loaded", "version", set.Version, "policies", len(set.Policies))
	data, err := json.Marshal(files)
	if err == nil {
		err = writeFile(p.cache, data)
	}
	if err != nil {
		p.log.Error("the central policies could not be saved for the next start", "error", err)
	}
	return nil
}

// Watch refreshes the policies until ctx ends.
func (p *Policies) Watch(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		refreshCtx, cancel := context.WithTimeout(ctx, time.Minute)
		err := p.Refresh(refreshCtx)
		cancel()
		if err != nil && ctx.Err() == nil {
			p.log.Error("central policies were not updated; the last good set stays", "error", err)
		}
	}
}

func isPolicyFile(name string) bool {
	ext := path.Ext(name)
	return (ext == ".yml" || ext == ".yaml") && !strings.HasPrefix(name, ".")
}

// Dir reads central policies from a folder.
type Dir string

// Load implements Source.
func (d Dir) Load(_ context.Context, have string) (*Files, error) {
	entries, err := os.ReadDir(string(d))
	if err != nil {
		return nil, err
	}
	files := &Files{Data: make(map[string]string)}
	sum := sha256.New()
	for _, e := range entries {
		if e.IsDir() || !isPolicyFile(e.Name()) {
			continue
		}
		f, err := os.Open(filepath.Join(string(d), e.Name()))
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(f, policy.MaxFileSize+1))
		f.Close()
		if err != nil {
			return nil, err
		}
		files.Data[e.Name()] = string(data)
		fmt.Fprintf(sum, "%s\x00%d\x00%s", e.Name(), len(data), data)
	}
	files.Version = "sha256:" + hex.EncodeToString(sum.Sum(nil))
	if files.Version == have {
		return nil, nil
	}
	return files, nil
}
