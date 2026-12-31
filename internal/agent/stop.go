package agent

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/georgejenkins/musical-spork/internal/monitor"
	"github.com/georgejenkins/musical-spork/internal/redact"
)

// stopJob makes the job fail and closes its network. end also ends all of its
// processes. The runner goes on, so that it can report the result. Steps that
// always run still do, but without a network.
func (a *agent) stopJob(al monitor.ReportAlert, end bool) {
	a.mu.Lock()
	first := a.health.Stopped == ""
	if first {
		a.health.Stopped = al.Name
	}
	a.mu.Unlock()
	if !first {
		return
	}
	cause := al.Name
	if al.Detail != "" {
		cause += ": " + al.Detail
	}
	if al.Program != "" {
		cause += ", by " + filepath.Base(al.Program)
	}
	a.problem(fmt.Sprintf("ci-guard stopped this job at %s, because its policy says so for this alert: %s.", now(), redact.Text(cause)))
	fmt.Fprintln(a.log, "stopping the job:", cause)
	if a.events != nil {
		a.events.closeNetwork()
	}
	if !end {
		return
	}
	began, err := uptime()
	if err != nil {
		a.problem("The job's processes could not be stopped: " + err.Error())
		return
	}
	// A process can start another just before it is ended.
	quiet, stop := 0, &moment{at: began}
	for i := 0; i < 200 && quiet < 3; i++ {
		list := a.jobProcesses(stop)
		for _, pid := range list {
			syscall.Kill(pid, syscall.SIGKILL)
		}
		if quiet++; len(list) > 0 {
			quiet = 0
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// process is what jobProcesses has to know about one.
type process struct {
	parent int
	start  uint64 // in hundredths of a second since the VM started
	uid    uint32
	name   string
}

// moment is when the job was stopped. Start times are only known to a hundredth
// of a second, so it also has the processes that were there at first.
type moment struct {
	at    uint64
	there map[int]bool
}

// before reports whether a process started before m.
func (m *moment) before(pid int, p process) bool {
	return p.start < m.at || (p.start == m.at && m.there[pid])
}

// jobProcesses lists the processes that the job started: those that descend
// from the runner, those of its user, and those in containers. It leaves out
// what the runner started after the stop, which is for the steps that always
// run.
func (a *agent) jobProcesses(stop *moment) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	all := make(map[int]process)
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil {
			if p, ok := readProcess(pid); ok {
				all[pid] = p
			}
		}
	}
	if stop.there == nil {
		stop.there = make(map[int]bool)
		for pid := range all {
			stop.there[pid] = true
		}
	}
	// The runner, whatever started it, and ci-guard.
	keep := slices.Concat(a.runner.pids, a.guard)
	for pid := a.runner.worker; pid > 1; pid = all[pid].parent {
		keep = append(keep, pid)
	}
	running := make(map[int]bool)
	for _, pid := range a.monitor.Running() {
		running[pid] = true
	}
	// of reports whether a process is the job's, and whether it is new.
	of := func(pid int) (job, later bool) {
		for range len(all) {
			p, ok := all[pid]
			if !ok {
				return job, false
			}
			top := p.parent == a.runner.worker || strings.HasPrefix(all[p.parent].name, "containerd-shim")
			if top && !stop.before(pid, p) {
				return true, true
			}
			if job = job || top || running[pid]; top {
				return job, false
			}
			pid = p.parent
		}
		return job, false
	}
	worker := all[a.runner.worker].start
	var out []int
	for pid, p := range all {
		inside := containerOf(pid) != ""
		if slices.Contains(keep, pid) || (inside && keepsContainer(pid)) {
			continue
		}
		job, later := of(pid)
		// The VM's own services can have the same user, but they started
		// before the job.
		if !later && (job || inside || (p.uid == a.runner.uid && p.start >= worker)) {
			out = append(out, pid)
		}
	}
	return out
}

func readProcess(pid int) (p process, ok bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	info, err := os.Stat(dir)
	if err != nil {
		return p, false
	}
	data, err := os.ReadFile(dir + "/stat")
	// The name can contain anything.
	first, last := bytes.IndexByte(data, '('), bytes.LastIndexByte(data, ')')
	if err != nil || first < 0 || last < first {
		return p, false
	}
	f := strings.Fields(string(data[last+1:]))
	if len(f) < 20 || f[0] == "Z" || f[0] == "X" { // it ended
		return p, false
	}
	p.name = string(data[first+1 : last])
	p.parent, _ = strconv.Atoi(f[1])
	p.start, err = strconv.ParseUint(f[19], 10, 64)
	p.uid = info.Sys().(*syscall.Stat_t).Uid
	return p, err == nil
}

// uptime returns how long the VM runs, as in process.start.
func uptime() (uint64, error) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	text, _, _ := strings.Cut(string(data), " ") // such as 1234.56
	return strconv.ParseUint(strings.Replace(text, ".", "", 1), 10, 64)
}

// keepsContainer reports whether a process only keeps the job's own container
// running. The runner needs that container for its last steps, such as
// ci-guard's own.
func keepsContainer(pid int) bool {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	return err == nil && bytes.Equal(data, []byte("tail\x00-f\x00/dev/null\x00"))
}
