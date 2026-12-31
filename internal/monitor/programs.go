package monitor

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/redact"
)

// maxPrograms is how many entries a job's record of programs has. Large builds
// start thousands of programs, but only a few hundred different ones.
const maxPrograms = 5000

// Program is a program that the same process of a step, or the same container,
// started one or more times from the same other program.
type Program struct {
	First time.Time
	Count int
	Path  string // as programName returns it
	Chain Chain  // what started it
}

type programKey struct{ anchor, path, starter string }

// Start is a program that a process is about to run.
type Start struct {
	File    string // its real path, or empty if it never had one
	Root    bool   // the process is root on the VM
	Hidden  bool   // its file was deleted, or never had a name
	Blocked bool   // it was stopped
	// NotAllowed means that the policy doesn't allow it. That only matters for
	// the steps' own processes.
	NotAllowed bool
}

const (
	// inMemory is the name of a program that never had a file.
	inMemory = "(in memory)"
	// tooLong is the name of one whose path is longer than Tetragon can read.
	tooLong = "(path too long)"
)

// Exec records that a process is about to run a program. chain describes the
// process as it was before. A script has two of these: one for itself and one
// for its interpreter.
func (m *Monitor) Exec(t time.Time, chain Chain, s Start) {
	if len(chain) == 0 {
		return
	}
	if s.File == "" && !isDaemon(chain[0]) { // runc runs a copy of itself in memory
		s.File = inMemory
		if !s.Hidden {
			s.File = tooLong
		}
	}
	m.mu.Lock()
	chain = m.follow(t, chain)
	if !s.Blocked {
		m.addProgram(t, chain, s.File)
	}
	byStep := chain[0].Container == "" && slices.ContainsFunc(chain, m.isRunner)
	gained := s.Root && !s.Blocked && !m.rootSince.IsZero() && t.After(m.rootSince) && byStep
	name := m.names.get(s.File)
	m.mu.Unlock()
	if gained {
		m.alert(t, chain, policy.AlertRootGained, name, false)
	}
	switch {
	case s.File == "":
	case s.File == inMemory:
		m.alert(t, chain, policy.AlertHiddenProgram, "it ran from memory", s.Blocked)
	case s.File == tooLong:
		m.alert(t, chain, policy.AlertHiddenProgram, "its path is too long to read", s.Blocked)
	case s.Hidden:
		m.alert(t, chain, policy.AlertHiddenProgram, "its file was deleted: "+strings.TrimSuffix(name, " (deleted)"), s.Blocked)
	case s.NotAllowed && byStep:
		m.alert(t, chain, policy.AlertProgramNotAllowed, name, s.Blocked)
	case loader.MatchString(s.File) && chain[0].Binary != "/usr/bin/ldd" && chain[0].Binary != "/bin/ldd":
		if s.Blocked {
			m.alert(t, chain, policy.AlertHiddenProgram, loaderRan, true)
			return
		}
		m.load(chain[0].PID, loading{at: t, chain: chain})
	}
}

const loaderRan = "the dynamic loader ran it"

// loading is what is known of a start of the dynamic loader: who starts it, or
// else its arguments. They come in two events.
type loading struct {
	at    time.Time
	chain Chain
	args  string
}

// Loaded says with which arguments a process now runs the dynamic loader. Exec
// has the same start, a moment earlier.
func (m *Monitor) Loaded(t time.Time, pid int, args string) {
	m.load(pid, loading{at: t, args: strings.TrimSpace(args)})
}

// load raises an alert once both events of a start are there, in any order. uv
// asks the loader for its version, which runs no program.
func (m *Monitor) load(pid int, l loading) {
	m.mu.Lock()
	start, run := m.loaders[pid], l
	if l.chain != nil {
		start, run = l, start
	}
	if start.chain == nil || run.at.IsZero() || run.at.Before(start.at) {
		m.loaders[pid] = l
		m.mu.Unlock()
		return
	}
	delete(m.loaders, pid)
	m.mu.Unlock()
	if run.args != "" && run.args != "--version" && run.args != "--help" {
		m.alert(start.at, start.chain, policy.AlertHiddenProgram, loaderRan, false)
	}
}

// unseen raises the alerts for loaders whose arguments never came.
func (m *Monitor) unseen(now time.Time) {
	m.mu.Lock()
	var late []loading
	for pid, l := range m.loaders {
		if now.Sub(l.at) > 5*time.Second {
			if l.chain != nil {
				late = append(late, l)
			}
			delete(m.loaders, pid)
		}
	}
	m.mu.Unlock()
	for _, l := range late {
		m.alert(l.at, l.chain, policy.AlertHiddenProgram, loaderRan, false)
	}
}

var runnersNode = regexp.MustCompile(`^/(?:home/runner/actions-runner/(?:cached/[^/]+|extracted)|opt/runner-cache)/externals/node[^/]*/bin/node$`)

// IsRunnersNode reports whether a program in the record is the Node.js that the
// runner brings for actions. GitHub's VMs differ in where they keep it, so that
// it is there says nothing about a job.
func IsRunnersNode(path string) bool { return runnersNode.MatchString(path) }

// loader matches the program that the kernel starts for others. A step that
// starts it by hand can have it run any file, and only the loader shows. ldd does
// this too, to list a program's libraries.
var loader = regexp.MustCompile(Loader)

// Loader is the pattern of its path.
const Loader = `/ld-(?:linux|musl|\d)[^/]*\.so(?:\.\d+)*$`

// WatchRoot raises an alert for each program that a step runs as root after a
// time. It is for jobs whose policy doesn't allow that.
func (m *Monitor) WatchRoot(from time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rootSince = from
}

// Installing says which process sets ci-guard up. The programs that it starts
// are left out until it has ended.
func (m *Monitor) Installing(pid int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.installer = pid
}

// Installed says when that process had ended.
func (m *Monitor) Installed(t time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.installed = t
}

// addProgram adds to the record. m.mu must be held.
func (m *Monitor) addProgram(t time.Time, chain Chain, file string) {
	anchor := m.anchor(chain)
	if file == "" || anchor == "" {
		return
	}
	// Docker starts runc for each container. A step could give a program of its
	// own that name.
	byDocker := !slices.ContainsFunc(chain, func(p Process) bool { return p.Container != "" || m.isRunner(p) })
	if byDocker && isDaemon(Process{Binary: file}) {
		return
	}
	if m.installer > 0 && (m.installed.IsZero() || t.Before(m.installed)) &&
		slices.ContainsFunc(chain, func(p Process) bool { return p.PID == m.installer }) {
		return
	}
	key := programKey{anchor, m.names.get(file), chain[0].Binary}
	if p := m.programs[key]; p != nil {
		p.Count++
		return
	}
	if len(m.programs) >= maxPrograms {
		m.unrecorded++
		return
	}
	p := &Program{First: t, Count: 1, Path: key.path, Chain: chain}
	m.programs[key] = p
	if byDocker {
		if e, ok := m.entered[chain[0].PID]; ok && t.Sub(e.at).Abs() < time.Second {
			p.enter(e.container)
		} else if len(m.entered) < maxPrograms {
			m.entered[chain[0].PID] = entry{at: t, program: p}
		}
	}
}

// entry is a process that begins to run a container's or a build's own program.
// Two events tell of it, in any order: one with the program's real path, and one
// with the container.
type entry struct {
	at        time.Time
	program   *Program // nil if the first event hasn't come
	container string
}

func (p *Program) enter(container string) {
	p.Chain = slices.Clone(p.Chain)
	p.Chain[0].Container = container
}

// Enter records that a process has begun to run in a container.
func (m *Monitor) Enter(t time.Time, pid int, container string) {
	if container == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.entered[pid]; ok && e.program != nil && t.Sub(e.at).Abs() < time.Second {
		e.program.enter(container)
		delete(m.entered, pid)
	} else if ok || len(m.entered) < maxPrograms {
		m.entered[pid] = entry{at: t, container: container}
	}
}

// anchor returns the exec ID of the process that decides which step a program
// belongs to, or nothing if it isn't the job's. m.mu must be held.
func (m *Monitor) anchor(chain Chain) string {
	inside := -1
	for i, p := range chain {
		if p.Container != "" {
			inside = i
		}
	}
	if i := slices.IndexFunc(chain, m.isRunner); i > 0 {
		return chain[i-1].ExecID
	}
	if inside >= 0 {
		return chain[inside].ExecID
	}
	// The daemons run programs of their own, such as runc, which starts the
	// first one of a container or of a build's instruction.
	i := slices.IndexFunc(chain, isDaemon)
	if i > 0 {
		i--
	}
	if i < 0 || (i == 0 && isDaemon(chain[0]) && !strings.HasSuffix(chain[0].Binary, "runc")) {
		return ""
	}
	return chain[i].ExecID
}

// ReportProgram is a program that was started one or more times by the same
// other one in the same step.
type ReportProgram struct {
	// ReportOrigin has the program's real path, without versions and random
	// names. It has no arguments.
	ReportOrigin
	StartedBy string    `json:"started_by"`
	Count     int       `json:"count"`
	First     time.Time `json:"first"`

	chain []string // the names of the programs that led to it
}

// reportPrograms adds the record to a report. m.mu must be held.
func (m *Monitor) reportPrograms(r *Report) {
	type key struct {
		steps, container, path, starter string
		source                          Source
	}
	index := make(map[key]int)
	list := make([]*Program, 0, len(m.programs))
	for _, p := range m.programs {
		list = append(list, p)
	}
	slices.SortFunc(list, func(a, b *Program) int {
		if c := a.First.Compare(b.First); c != 0 {
			return c
		}
		return strings.Compare(a.Path+"\x00"+a.Chain[0].ExecID, b.Path+"\x00"+b.Chain[0].ExecID)
	})
	for _, p := range list {
		o := m.reportOrigin(p.First, p.Chain)
		if !o.FromJob() {
			continue
		}
		o.Program, o.Args = p.Path, ""
		by := m.names.get(p.Chain[0].Binary)
		k := key{stepsKey(o.Steps), o.Container, o.Program, by, o.Source}
		if i, ok := index[k]; ok {
			r.Programs[i].Count += p.Count
			continue
		}
		index[k] = len(r.Programs)
		r.Programs = append(r.Programs, ReportProgram{o, by, p.Count, p.First, append(m.chainOf(p.Chain), program(p.Path))})
	}
}

// inBaseline names a program as in a baseline. Those of containers and image
// builds are kept apart, because an image brings its own files.
func (p *ReportProgram) inBaseline() string {
	if p.Source == SourceStep {
		return p.Program
	}
	return "container:" + p.Program
}

// StartedPrograms lists the programs that the job's steps started before a
// time, as a baseline does.
func (r *Report) StartedPrograms(until time.Time) (out []string) {
	seen := make(map[string]bool)
	for i := range r.Programs {
		p := &r.Programs[i]
		// Each run could have another program under such a name, and there is an
		// alert.
		if name := p.inBaseline(); p.First.Before(until) && !seen[name] && p.Program != inMemory && p.Program != tooLong {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// newPrograms returns an alert for each program that the baseline doesn't have.
func (r *Report) newPrograms(list []string) (out []ReportAlert) {
	if len(list) == 0 {
		return nil
	}
	fresh := make(map[string]bool)
	for _, name := range list {
		fresh[name] = true
	}
	for i := range r.Programs {
		p := &r.Programs[i]
		if name := p.inBaseline(); fresh[name] {
			delete(fresh, name)
			a := ReportAlert{ReportOrigin: p.ReportOrigin, Chain: p.chain, Name: policy.AlertNewProgram, Detail: p.Program, Count: p.Count, First: p.First}
			a.Program = p.StartedBy
			out = append(out, a)
		}
	}
	return out
}

// maxChain is how many programs an alert's chain has.
const maxChain = 8

// chainOf lists the programs that led to an action, from the step's first one
// to the one that did it, without the same one twice in a row. m.mu must be held.
func (m *Monitor) chainOf(chain Chain) []string {
	end := slices.IndexFunc(chain, func(p Process) bool { return m.isRunner(p) || isDaemon(p) })
	if end < 0 {
		end = len(chain)
	}
	var out []string
	for i := end - 1; i >= 0; i-- {
		if name := program(m.names.get(chain[i].Binary)); len(out) == 0 || out[len(out)-1] != name {
			out = append(out, name)
		}
	}
	if len(out) > maxChain {
		out = slices.Concat(out[:maxChain/2], []string{"…"}, out[len(out)-maxChain/2+1:])
	}
	return out
}

var (
	// hash is a commit, a checksum or a UUID.
	hash = regexp.MustCompile(`\b[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|\b[0-9a-f]{8,}\b`)
	// number is a number or a version. The names of processors stay.
	number = regexp.MustCompile(`x86_64|i[3-6]86|aarch64|(?:x|amd|arm|lib|win|linux)(?:32|64)|\bv?\d+(?:\.\d+)*|\d+(?:\.\d+)*`)
	arch   = regexp.MustCompile(`^(?:x86_64|i[3-6]86|aarch64|(?:x|amd|arm|lib|win|linux)(?:32|64))$`)
	// temporary folders hold files with random names.
	temporary = regexp.MustCompile(`^(/tmp|/var/tmp|/dev/shm|/run/user/\d+|/home/[^/]+/work/_temp|/__w/_temp)/`)
	// The names that Python, PyInstaller and mktemp make have no separator.
	randomStart = regexp.MustCompile(`^(tmp|_MEI)[A-Za-z0-9_]{6,}$`)
	randomEnd   = regexp.MustCompile(`^(.*[-_.])([A-Za-z0-9]{6,})$`)
)

// programName returns a program's path in the form that the record uses:
// without secrets, and with * for versions and random names, so that the same
// program has the same name in the next run.
func programName(file string) string {
	folder, name := path.Split(file)
	temp := len(temporary.FindString(folder))
	var b strings.Builder
	at := 0
	for part := range strings.SplitAfterSeq(folder, "/") {
		s := strings.TrimSuffix(part, "/")
		s = withoutHash(s)
		if at >= temp && temp > 0 {
			s = withoutRandom(s)
		}
		s = withoutNumbers(s)
		b.WriteString(s)
		b.WriteString(part[len(strings.TrimSuffix(part, "/")):])
		at += len(part)
	}
	name = withoutHash(name)
	if temp > 0 {
		name = withoutNumbers(withoutRandom(name))
	}
	b.WriteString(name)
	return redact.Path(b.String())
}

// nameCache remembers what a slow function made of a path.
type nameCache struct {
	of    func(string) string
	known map[string]string
}

func newNames(of func(string) string) *nameCache { return &nameCache{of, make(map[string]string)} }

func (n *nameCache) get(file string) string {
	name, ok := n.known[file]
	if !ok {
		name = n.of(file)
		if len(n.known) < maxPrograms {
			n.known[file] = name
		}
	}
	return name
}

func withoutHash(s string) string {
	return hash.ReplaceAllStringFunc(s, func(h string) string {
		if !strings.ContainsAny(h, "0123456789") {
			return h // a word such as "deadbeef"
		}
		return "*"
	})
}

func withoutNumbers(s string) string {
	var b strings.Builder
	end := 0
	for _, at := range number.FindAllStringIndex(s, -1) {
		n := s[at[0]:at[1]]
		b.WriteString(s[end:at[0]])
		end = at[1]
		// One digit between letters is part of a word, such as e2e.
		inWord := len(n) == 1 && at[0] > 0 && at[1] < len(s) && isLetter(s[at[0]-1]) && isLetter(s[at[1]])
		if inWord || arch.MatchString(n) {
			b.WriteString(n)
		} else {
			b.WriteByte('*')
		}
	}
	return b.String() + s[end:]
}

func isLetter(b byte) bool { return b|0x20 >= 'a' && b|0x20 <= 'z' }

func withoutRandom(s string) string {
	if m := randomStart.FindStringSubmatch(s); m != nil {
		return m[1] + "*"
	}
	if m := randomEnd.FindStringSubmatch(s); m != nil && isRandom(m[2]) {
		return m[1] + "*"
	}
	return s
}

// isRandom reports whether a word looks as if a program made it up: with
// letters after a digit, or with capitals after its first letter.
func isRandom(s string) bool {
	digits, mixed, capitals, small := false, false, false, false
	for i, r := range s {
		switch {
		case unicode.IsDigit(r):
			digits = true
			continue
		case unicode.IsUpper(r):
			capitals = capitals || i > 0
		default:
			small = true
		}
		mixed = mixed || digits
	}
	return mixed || (capitals && small)
}
