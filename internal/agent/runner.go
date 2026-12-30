package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/georgejenkins/musical-spork/internal/tetragon"
)

// runner is the GitHub runner on this VM.
type runner struct {
	pids []int
	root string // its folder, which varies between images
	log  string // the open Worker_*.log
}

// findRunner locates the runner through its running processes.
func findRunner(proc string) (*runner, error) {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil, err
	}
	r := &runner{}
	worker := 0
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		exe, err := os.Readlink(filepath.Join(proc, e.Name(), "exe"))
		if err != nil || !tetragon.IsRunner(exe) {
			continue
		}
		r.pids = append(r.pids, pid)
		if filepath.Base(exe) == "Runner.Worker" {
			if worker != 0 {
				return nil, errors.New("found more than one Runner.Worker; only one job per VM is supported")
			}
			worker = pid
			r.root = filepath.Dir(filepath.Dir(exe))
		}
	}
	if worker == 0 {
		return nil, errors.New("found no Runner.Worker process")
	}
	slices.Sort(r.pids)
	if r.log, err = openLog(filepath.Join(proc, strconv.Itoa(worker), "fd")); err != nil {
		return nil, err
	}
	return r, nil
}

// openLog finds the diagnostic log that the worker is writing to.
func openLog(fdDir string) (string, error) {
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return "", err
	}
	for _, fd := range fds {
		target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
		if err != nil {
			continue
		}
		base := filepath.Base(target)
		if strings.HasPrefix(base, "Worker_") && strings.HasSuffix(base, ".log") {
			return target, nil
		}
	}
	return "", fmt.Errorf("the runner has no open Worker_*.log")
}
