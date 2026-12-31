package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/redact"
	"github.com/georgejenkins/ci-guard/internal/tetragon"
)

const (
	// The runner makes a file of each kind for every step. GITHUB_ENV and
	// GITHUB_PATH have their names.
	envFile  = "set_env_"
	pathFile = "add_path_"

	// maxSettings is more than the variables of a program can have together.
	maxSettings   = 8 << 20
	maxFolders    = 200
	maxFiles      = 100 // the runner only has a few at a time
	maxWriters    = 20  // for each file
	maxWritten    = 1000
	maxOverridden = 5 // programs in an alert
	// writerDelay is how long Tetragon's event about a file can take.
	writerDelay = time.Second
	// settingsPause limits how often files are read again while they change.
	settingsPause = 10 * time.Millisecond
)

// settings looks at what steps leave for later ones in GITHUB_ENV and
// GITHUB_PATH. The runner reads these files when a step has ended, and deletes
// them when the next one begins. The kernel says when one changes, and Tetragon
// who opened it. Values are never recorded.
type settings struct {
	monitor   *monitor.Monitor
	risky     *policy.RiskySettings // what to look for
	runner    []int                 // process IDs
	workspace string                // on the VM, like the others
	work      string                // what a job in a container knows as /__w
	temp      string                // the runner's temporary folder
	folder    string                // has the files
	// container means that the job's steps run in one.
	container bool
	problem   func(string)
	missed    bool // some settings may be missing, and problem was told

	events *os.File
	fd     int // of events
	watch  int // of folder, or -1

	mu      sync.Mutex // held while files are read
	files   map[string]*settingFile
	own     map[string]bool    // the files of the step that installs ci-guard
	folders map[string]*folder // that PATH has for later steps
	pending []finding

	writersMu sync.Mutex
	writers   map[string][]writer // by file, the latest last
}

type settingFile struct {
	file  *os.File
	found map[string]bool // details of its findings
}

type folder struct {
	seen map[string]bool // programs in it that shouldn't be
}

// writer is a process that opened a file to change it.
type writer struct {
	at    time.Time
	chain monitor.Chain
}

// finding is an alert that waits for its writer.
type finding struct {
	at           time.Time
	file, detail string // file is empty if any step could have done it
}

// newSettings begins to follow the files. home is the runner's home folder.
func newSettings(m *monitor.Monitor, risky *policy.RiskySettings, runner []int, workspace, home string, container bool, problem func(string)) (*settings, error) {
	work := filepath.Join(workspace, "../..")
	s := &settings{
		monitor: m, risky: risky, runner: runner, workspace: workspace, work: work, temp: filepath.Join(work, "_temp"),
		container: container, problem: problem, watch: -1,
		files: make(map[string]*settingFile), own: make(map[string]bool), folders: make(map[string]*folder), writers: make(map[string][]writer),
	}
	s.folder = filepath.Join(s.temp, tetragon.SettingsFolder)
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	s.fd, s.events = fd, os.NewFile(uintptr(fd), "inotify")
	const moved = syscall.IN_CREATE | syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO
	if _, err = syscall.InotifyAddWatch(fd, s.temp, moved|syscall.IN_ONLYDIR); err == nil {
		err = s.follow()
	}
	var list []fs.DirEntry
	if err == nil {
		list, err = os.ReadDir(s.folder)
	}
	if err != nil {
		s.events.Close()
		return nil, err
	}
	for _, e := range list {
		s.own[e.Name()] = true
	}
	// The runner's own PATH has folders that a step can write to.
	if !container {
		for _, dir := range []string{".local/bin", ".cargo/bin", ".dotnet/tools", ".config/composer/vendor/bin"} {
			dir = filepath.Join(home, dir)
			s.folders[dir] = &folder{seen: make(map[string]bool)}
			s.replaced(dir) // what is there now came with the VM
		}
	}
	return s, nil
}

// follow watches the folder at its path, which can be a new one.
func (s *settings) follow() error {
	const changed = syscall.IN_CREATE | syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO | syscall.IN_DELETE | syscall.IN_CLOSE_WRITE | syscall.IN_CLOSE_NOWRITE
	wd, err := syscall.InotifyAddWatch(s.fd, s.folder, changed|syscall.IN_ONLYDIR|syscall.IN_DONT_FOLLOW)
	if err != nil {
		return fmt.Errorf("watching %s: %w", s.folder, err)
	}
	if s.watch >= 0 && s.watch != wd {
		syscall.InotifyRmWatch(s.fd, uint32(s.watch))
	}
	s.watch = wd
	return nil
}

// opened handles an event about a file that a process opens to change it.
func (s *settings) opened(t time.Time, chain monitor.Chain, name string) {
	if slices.Contains(s.runner, chain[0].PID) || (!strings.HasPrefix(name, envFile) && !strings.HasPrefix(name, pathFile)) {
		return
	}
	s.writersMu.Lock()
	defer s.writersMu.Unlock()
	list := s.writers[name]
	if list == nil && len(s.writers) >= maxWritten {
		return
	}
	if len(list) == maxWriters {
		list = slices.Delete(list, 0, 1)
	}
	s.writers[name] = append(list, writer{t, chain})
}

// run follows the files until ctx ends.
func (s *settings) run(ctx context.Context) {
	defer context.AfterFunc(ctx, func() { s.events.Close() })()
	buf := make([]byte, 64<<10)
	for {
		s.events.SetReadDeadline(time.Now().Add(writerDelay))
		n, err := s.events.Read(buf)
		if ctx.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			s.problem("Settings that steps leave for later ones were no longer checked: " + err.Error())
			return
		}
		s.mu.Lock()
		if n > 0 {
			s.handle(buf[:n])
		}
		s.settle(time.Now().Add(-writerDelay))
		s.mu.Unlock()
		if n > 0 {
			time.Sleep(settingsPause)
		}
	}
}

// handle reads the files that events name. s.mu must be held.
func (s *settings) handle(events []byte) {
	// They stay in order, because the runner's own files come first.
	var names []string
	seen := make(map[string]bool)
	again, begins := false, false
	for len(events) >= syscall.SizeofInotifyEvent {
		wd, mask := int(int32(binary.NativeEndian.Uint32(events))), binary.NativeEndian.Uint32(events[4:])
		end := syscall.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(events[12:]))
		if end > len(events) {
			break
		}
		name := string(bytes.TrimRight(events[syscall.SizeofInotifyEvent:end], "\x00"))
		events = events[end:]
		switch {
		case mask&syscall.IN_Q_OVERFLOW != 0:
			s.miss()
			again = true
		case wd != s.watch:
			again = again || name == tetragon.SettingsFolder
		case mask&syscall.IN_IGNORED != 0:
			s.watch = -1
		default:
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
			begins = begins || mask&syscall.IN_CREATE != 0
		}
	}
	if again {
		s.scan()
	}
	for _, name := range names {
		s.look(name)
	}
	if begins {
		s.lookAgain()
	}
}

// miss says once that a step made more changes than can be followed.
func (s *settings) miss() {
	if !s.missed {
		s.missed = true
		s.problem("Too many files changed at once, so some settings that steps left for later ones may be missing.")
	}
}

// scan reads all files, also those in a new folder. s.mu must be held.
func (s *settings) scan() {
	err := s.follow()
	if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
		s.find("", "the runner's folder for GITHUB_ENV was replaced with something else")
	}
	list, _ := os.ReadDir(s.folder)
	for _, e := range list {
		s.look(e.Name())
	}
	for name := range s.files {
		s.look(name)
	}
}

// find adds a finding. s.mu must be held.
func (s *settings) find(file, detail string) {
	if f := s.files[file]; f != nil {
		if f.found[detail] {
			return
		}
		f.found[detail] = true
	}
	s.pending = append(s.pending, finding{time.Now(), file, detail})
}

// look reads one of the files. A file that was deleted or replaced is read for
// the last time. s.mu must be held.
func (s *settings) look(name string) {
	if s.own[name] || (!strings.HasPrefix(name, envFile) && !strings.HasPrefix(name, pathFile)) {
		return
	}
	f := s.files[name]
	if f != nil && f.file != nil {
		s.read(name, f.file)
	}
	info, err := os.Lstat(filepath.Join(s.folder, name))
	if err != nil {
		if f != nil {
			f.close()
			delete(s.files, name)
		}
		return
	}
	if f != nil && f.file != nil {
		if old, err := f.file.Stat(); err == nil && os.SameFile(old, info) {
			return
		}
	}
	if f == nil && len(s.files) >= maxFiles {
		s.miss()
		return
	}
	if f == nil {
		f = &settingFile{found: make(map[string]bool)}
		s.files[name] = f
	}
	f.close()
	// The runner would follow a link, and wait for a pipe.
	file, err := os.OpenFile(filepath.Join(s.folder, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err == nil {
		if info, err = file.Stat(); err == nil && !info.Mode().IsRegular() {
			err = errors.New("not a regular file")
		}
		if err != nil {
			file.Close()
		}
	}
	if err != nil {
		s.find(name, variable(name)+" was replaced with something other than a file")
		return
	}
	f.file = file
	s.read(name, file)
}

func (f *settingFile) close() {
	if f.file != nil {
		f.file.Close()
		f.file = nil
	}
}

func variable(file string) string {
	if strings.HasPrefix(file, envFile) {
		return "GITHUB_ENV"
	}
	return "GITHUB_PATH"
}

func (s *settings) read(name string, file *os.File) {
	data, err := io.ReadAll(io.NewSectionReader(file, 0, maxSettings+1))
	if err != nil || len(data) > maxSettings {
		s.find(name, variable(name)+" can't be checked, because it is too large")
		return
	}
	if strings.HasPrefix(name, envFile) {
		for _, v := range riskyVariables(plain(data), s.risky) {
			s.find(name, "GITHUB_ENV sets "+v)
		}
		return
	}
	for dir := range strings.FieldsFuncSeq(plain(data), func(r rune) bool { return r == '\n' || r == '\r' }) {
		dir = s.locate(dir)
		if dir == "" || isSystemFolder(dir) || s.folders[dir] != nil {
			continue // lookAgain finds what is new in a folder that is known
		}
		if len(s.folders) >= maxFolders {
			s.find(name, "GITHUB_PATH adds more folders than can be checked")
			return
		}
		s.folders[dir] = &folder{seen: make(map[string]bool)}
		if detail := s.replaced(dir); detail != "" {
			s.find(name, detail)
		}
	}
}

// lookAgain finds programs that were put into one of PATH's folders later on.
func (s *settings) lookAgain() {
	for dir := range s.folders {
		if detail := s.replaced(dir); detail != "" {
			s.find("", detail)
		}
	}
}

// locate returns where a folder in GITHUB_PATH is on the VM, or nothing if it
// is inside a container.
func (s *settings) locate(dir string) string {
	if !filepath.IsAbs(dir) {
		return filepath.Join(s.workspace, dir)
	}
	dir = filepath.Clean(dir)
	if !s.container {
		return dir
	}
	for _, m := range [][2]string{{"/__w", s.work}, {"/github/home", filepath.Join(s.temp, "_github_home")}} {
		if rest, ok := strings.CutPrefix(dir, m[0]); ok && (rest == "" || rest[0] == '/') {
			return m[1] + rest
		}
	}
	return ""
}

// replaced says which programs that a folder of PATH shouldn't have are new in it.
func (s *settings) replaced(dir string) string {
	seen := s.folders[dir].seen
	var list []string
	for _, name := range s.risky.Programs {
		if !seen[name] && overrides(filepath.Join(dir, name)) {
			seen[name] = true
			list = append(list, name)
		}
	}
	if len(list) == 0 {
		return ""
	}
	more := ""
	if n := len(list) - maxOverridden; n > 0 {
		list, more = list[:maxOverridden], fmt.Sprintf(" and %d more", n)
	}
	return redact.Text(dir) + " replaces " + strings.Join(list, ", ") + more
}

// overrides reports whether there is a program that isn't just a link to the
// system's own.
func overrides(file string) bool {
	info, err := os.Lstat(file)
	if err != nil {
		return false
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err := os.Readlink(file)
		return err == nil && !isSystemFolder(filepath.Dir(target))
	}
	return info.Mode().IsRegular() && info.Mode()&0o111 != 0
}

func isSystemFolder(dir string) bool {
	switch path.Clean(dir) {
	case "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/snap/bin":
		return true
	}
	return false
}

// settle raises the alerts for findings up to a time. s.mu must be held.
func (s *settings) settle(until time.Time) {
	s.writersMu.Lock()
	defer s.writersMu.Unlock()
	s.pending = slices.DeleteFunc(s.pending, func(f finding) bool {
		if f.at.After(until) {
			return false
		}
		list := s.writers[f.file]
		i := len(list) - 1
		for i > 0 && list[i].at.After(f.at) {
			i--
		}
		if i >= 0 {
			s.monitor.Alert(f.at, list[i].chain, policy.AlertRiskySetting, f.detail, false)
		} else {
			s.monitor.RiskySetting(f.at, f.detail)
		}
		return true
	})
	for name, list := range s.writers {
		if s.files[name] == nil && list[len(list)-1].at.Before(until.Add(-time.Minute)) {
			delete(s.writers, name)
		}
	}
}

// finish reads everything again and raises all alerts.
func (s *settings) finish() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scan()
	s.lookAgain()
	s.settle(time.Now())
}

// plain returns a file's text as the runner sees it. It accepts wider encodings
// too. All the names that matter are ASCII, so dropping the zeros is enough.
func plain(data []byte) string {
	for _, mark := range []string{"\xff\xfe", "\xfe\xff", "\x00\x00\xfe\xff"} {
		if bytes.HasPrefix(data, []byte(mark)) {
			return string(bytes.ReplaceAll(data[len(mark):], []byte{0}, nil))
		}
	}
	return string(bytes.TrimPrefix(data, []byte("\ufeff")))
}

// riskyVariables returns the names of the risky variables in GITHUB_ENV. Where
// the runner stops because of a mistake, so does this.
func riskyVariables(text string, r *policy.RiskySettings) (list []string) {
	line := func() (string, bool) {
		l, rest, found := strings.Cut(text, "\n")
		text = rest
		return l, found
	}
	for text != "" {
		l, _ := line()
		if l == "" {
			continue
		}
		equals, block := strings.Index(l, "="), strings.Index(l, "<<")
		var name, value string
		switch {
		case equals >= 0 && (block < 0 || equals < block):
			name, value = l[:equals], l[equals+1:]
		case block > 0 && len(l) > block+2:
			end := l[block+2:]
			name = l[:block]
			var b strings.Builder
			for {
				l, more := line()
				if l == end {
					break
				}
				if !more {
					return list
				}
				b.WriteString(l + "\n")
			}
			value = strings.TrimSuffix(b.String(), "\n")
		default:
			return list
		}
		if risky := r.Variable(name, value); risky != "" && !slices.Contains(list, risky) {
			list = append(list, risky)
		}
	}
	return list
}
