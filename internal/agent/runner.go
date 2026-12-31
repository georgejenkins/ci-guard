package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/georgejenkins/musical-spork/internal/tetragon"
)

// runner is the GitHub runner on this VM.
type runner struct {
	pids   []int
	worker int    // the process that runs the job
	exe    string // its program
	parent string // the program that started it
	uid    uint32 // its user
	root   string // its folder, which varies between images
	log    string // the open Worker_*.log
}

// findRunner locates the runner through its running processes.
func findRunner(proc string) (*runner, error) {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil, err
	}
	r := &runner{}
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
			if r.worker != 0 {
				return nil, errors.New("found more than one Runner.Worker; only one job per VM is supported")
			}
			r.worker, r.exe = pid, exe
			r.root = filepath.Dir(filepath.Dir(exe))
		}
	}
	if r.worker == 0 {
		return nil, errors.New("found no Runner.Worker process")
	}
	slices.Sort(r.pids)
	info, err := os.Stat(filepath.Join(proc, strconv.Itoa(r.worker)))
	if err != nil {
		return nil, err
	}
	r.uid = info.Sys().(*syscall.Stat_t).Uid
	r.parent = parentProgram(proc, r.worker)
	if r.log, err = openLog(filepath.Join(proc, strconv.Itoa(r.worker), "fd")); err != nil {
		return nil, err
	}
	return r, nil
}

// parentProgram returns the program that started a process, if it still runs.
func parentProgram(proc string, pid int) string {
	status, _ := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "status"))
	_, after, _ := strings.Cut(string(status), "\nPPid:")
	line, _, _ := strings.Cut(after, "\n")
	exe, _ := os.Readlink(filepath.Join(proc, strings.TrimSpace(line), "exe"))
	return exe
}

// tools returns the folder with the runner's copies of Node.js. The runner
// mounts it into job containers. On hosted runners it is a link.
func (r *runner) tools() string {
	const name = "externals"
	dir, err := filepath.EvalSymlinks(filepath.Join(r.root, name))
	if err != nil || filepath.Base(dir) != name {
		return ""
	}
	return dir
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
