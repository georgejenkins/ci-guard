package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
)

// Binding ties a policy to one attempt of one job. It never changes.
type Binding struct {
	Identity Identity `json:"identity"`
	// JobID is the job's ID in its workflow file. The agent said it, before the
	// job's first step. It is empty if the agent is too old for that.
	JobID string `json:"job_id,omitempty"`
	// Ticket means that the job asked with a ticket. Identity then has what the
	// guard job's token said about the run.
	Ticket bool `json:"ticket,omitempty"`
	// BindResponse is what the agent on the job's VM gets.
	api.BindResponse
}

// Store keeps bindings on disk, so that a restart can't loosen a policy.
type Store struct{ dir string }

// keep is longer than GitHub lets a job run or be retried.
const keep = 60 * 24 * time.Hour

// OpenStore returns a store in dir, which it creates if needed.
func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir}, nil
}

func (s *Store) file(checkRunID, runAttempt string) (string, error) {
	if !isID(checkRunID) || !isID(runAttempt) {
		return "", errors.New("invalid job ID")
	}
	return filepath.Join(s.dir, checkRunID+"-"+runAttempt+".json"), nil
}

// Get returns a job's binding, or nil if it has none.
func (s *Store) Get(checkRunID, runAttempt string) (*Binding, error) {
	name, err := s.file(checkRunID, runAttempt)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b := new(Binding)
	if err := json.Unmarshal(data, b); err != nil {
		return nil, fmt.Errorf("reading %s: %w", name, err)
	}
	return b, nil
}

// Create saves b unless its job already has a binding. It returns the binding
// that holds, and whether that is b.
func (s *Store) Create(b *Binding) (*Binding, bool, error) {
	name, err := s.file(b.Identity.CheckRunID, b.Identity.RunAttempt)
	if err != nil {
		return nil, false, err
	}
	data, err := json.Marshal(b)
	if err != nil {
		return nil, false, err
	}
	if created, err := createFile(name, data); err != nil || created {
		return b, created, err
	}
	old, err := s.Get(b.Identity.CheckRunID, b.Identity.RunAttempt)
	if err == nil && old == nil {
		err = errors.New("the binding disappeared")
	}
	return old, false, err
}

// Since returns the bindings that were made after a time.
func (s *Store) Since(t time.Time) (list []*Binding, err error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || info.ModTime().Before(t) {
			continue
		}
		id, attempt, _ := strings.Cut(strings.TrimSuffix(e.Name(), ".json"), "-")
		if !isID(id) || !isID(attempt) {
			continue
		}
		b, err := s.Get(id, attempt)
		if b != nil {
			list = append(list, b)
		}
		errs = append(errs, err)
	}
	return list, errors.Join(errs...)
}

// Prune deletes bindings of jobs that ended long ago.
func (s *Store) Prune(now time.Time) error { return prune(s.dir, now) }

// prune deletes files that haven't changed for a long time.
func prune(dir string, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		info, err := e.Info()
		if err == nil && now.Sub(info.ModTime()) > keep {
			err = os.Remove(filepath.Join(dir, e.Name()))
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// writeTemp writes data to a new file beside name and flushes it to disk.
func writeTemp(name string, data []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(name), ".tmp-*")
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// createFile writes a new file in one step. It returns false if name exists.
func createFile(name string, data []byte) (bool, error) {
	tmp, err := writeTemp(name, data)
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp)
	// Unlike a rename, a link fails if the name exists. The first one wins.
	if err := os.Link(tmp, name); errors.Is(err, fs.ErrExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return true, syncDir(filepath.Dir(name))
}

// writeFile replaces name in one step.
func writeFile(name string, data []byte) error {
	tmp, err := writeTemp(name, data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, name); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(name))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
