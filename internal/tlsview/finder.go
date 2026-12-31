package tlsview

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// finder looks for TLS libraries in processes and attaches probes to them.
type finder struct {
	programs map[string]*ebpf.Program
	options  Options
	own      version // ci-guard's own program is never read

	// disk is the device of the VM's own file system.
	disk uint64
	// changes tells when a file that has probes changes.
	changes *os.File

	// Work about one process always goes to the same worker, in order.
	workers []chan task
	wait    sync.WaitGroup
	closing sync.WaitGroup

	mu    sync.Mutex
	known map[version]*inspection
	files map[inode]*library
	watch map[int32]*library

	last atomic.Uint32 // the number of the latest probe
}

type task struct {
	kind uint16
	pid  int
	done func() // can be nil
}

type inode struct{ dev, ino uint64 }

// version identifies a file with its contents.
type version struct {
	inode
	size    int64
	changed unix.Timespec
}

// inspection is what a file contains.
type inspection struct {
	once   sync.Once
	points []point
	err    error
}

// library is a program or library that can send data over TLS. The kernel keeps
// the code that a probe takes the place of, so a file mustn't change while it
// has one. It also keeps the file and its file system in use.
type library struct {
	mu      sync.Mutex
	version version
	links   []link.Link
	users   map[int]bool // the processes that use it
	stays   bool         // even without a user
}

const (
	workers  = 8
	maxKnown = 20000
	// maxBacklog is how many tasks can wait for each worker.
	maxBacklog = 8192

	// kindRunning is for processes that ran before the finder.
	kindRunning = 100

	// goProbe is set in the numbers of probes in Go programs.
	goProbe = 1 << 15
)

// systemLibraries are where Linux distributions keep them.
var systemLibraries = []string{"/usr/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/lib", "/usr/local/lib"}

func newFinder(programs map[string]*ebpf.Program, o Options) (*finder, error) {
	f := &finder{
		programs: programs, options: o,
		known: make(map[version]*inspection), files: make(map[inode]*library), watch: make(map[int32]*library),
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	defer self.Close()
	if f.own, _, err = identify(self); err != nil {
		return nil, err
	}
	var root unix.Stat_t
	if err := unix.Stat("/", &root); err != nil {
		return nil, err
	}
	f.disk = root.Dev
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	f.changes = os.NewFile(uintptr(fd), "inotify")
	f.wait.Go(f.follow)
	for range workers {
		c := make(chan task, maxBacklog)
		f.workers = append(f.workers, c)
		f.wait.Go(func() { f.work(c) })
	}
	return f, nil
}

// close must not be called at the same time as send.
func (f *finder) close() {
	for _, c := range f.workers {
		close(c)
	}
	f.changes.Close()
	f.wait.Wait()
	for _, l := range f.files {
		f.detach(l)
	}
	f.closing.Wait()
}

// follow removes the probes of files that change.
func (f *finder) follow() {
	buf := make([]byte, 64<<10)
	for {
		n, err := f.changes.Read(buf)
		if err != nil {
			return
		}
		for b := buf[:n]; len(b) >= unix.SizeofInotifyEvent; {
			var e unix.InotifyEvent
			if _, err := binary.Decode(b, binary.NativeEndian, &e); err != nil {
				return
			}
			b = b[min(len(b), unix.SizeofInotifyEvent+int(e.Len)):]
			f.changed(e.Wd, e.Mask)
		}
	}
}

func (f *finder) changed(wd int32, mask uint32) {
	f.mu.Lock()
	var list []*library
	if mask&unix.IN_Q_OVERFLOW != 0 {
		// Any of them may have changed.
		list = slices.Collect(maps.Values(f.watch))
		clear(f.watch)
	} else if l := f.watch[wd]; l != nil {
		list = append(list, l)
		delete(f.watch, wd)
	}
	f.mu.Unlock()
	for _, l := range list {
		l.mu.Lock()
		f.detach(l)
		l.mu.Unlock()
	}
}

// send says that something happened to a process.
func (f *finder) send(kind uint16, pid int) {
	select {
	case f.workers[pid%workers] <- task{kind: kind, pid: pid}:
	default:
		f.options.Gap("Some TLS requests were missed, because there were too many processes at once.")
	}
}

func (f *finder) work(tasks chan task) {
	procs := make(map[int]*process)
	for t := range tasks {
		p := procs[t.pid]
		if p != nil && (t.kind == kindExec || t.kind == kindExit) {
			p.release()
			delete(procs, t.pid)
			p = nil
		}
		if t.kind == kindExit {
			continue
		}
		if p == nil {
			p = &process{finder: f, pid: t.pid, seen: make(map[string]bool)}
		}
		switch t.kind {
		case kindExec:
			p.look(fmt.Sprintf("/proc/%d/exe", p.pid))
		case kindConnect, kindRunning:
			p.libraries()
			p.explain(t.kind == kindConnect)
		}
		if len(p.uses) > 0 {
			procs[t.pid] = p
			// Its end may have been handled already.
			if _, err := os.Stat(fmt.Sprintf("/proc/%d", t.pid)); err != nil {
				p.release()
				delete(procs, t.pid)
			}
		}
		if t.done != nil {
			t.done()
		}
	}
}

// system covers the system's libraries, and what runs already.
func (f *finder) system() error {
	for _, dir := range systemLibraries {
		for _, pattern := range []string{"libssl.so*", "libgnutls.so*"} {
			paths, _ := filepath.Glob(filepath.Join(dir, pattern))
			for _, path := range paths {
				file, err := os.Open(path)
				if err != nil {
					continue
				}
				_, err = f.attach(file, 0)
				file.Close()
				var failed *attachError
				if errors.As(err, &failed) {
					return err
				}
			}
		}
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	var all sync.WaitGroup
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid != os.Getpid() && !slices.Contains(f.options.Ignore, pid) {
			all.Add(1)
			f.workers[pid%workers] <- task{kindRunning, pid, all.Done}
		}
	}
	all.Wait()
	return nil
}

// process is a process that may use TLS.
type process struct {
	finder  *finder
	pid     int
	seen    map[string]bool // its files, as in /proc/PID/maps
	uses    []*library
	alive   bool
	problem error
}

// libraries looks at everything that the process has loaded.
func (p *process) libraries() {
	list, err := os.Open(fmt.Sprintf("/proc/%d/maps", p.pid))
	if err != nil {
		p.alive = false
		return
	}
	defer list.Close()
	p.alive = false
	for s := bufio.NewScanner(list); s.Scan(); {
		p.alive = true
		// START-END PERMISSIONS OFFSET DEVICE INODE PATH
		fields := strings.Fields(s.Text())
		if len(fields) < 6 || !strings.Contains(fields[1], "x") || fields[4] == "0" {
			continue
		}
		file := fields[3] + " " + fields[4]
		if !p.seen[file] {
			p.seen[file] = true
			p.look(fmt.Sprintf("/proc/%d/map_files/%s", p.pid, fields[0]))
		}
	}
}

// explain says why a process that connects can't be read.
func (p *process) explain(connects bool) {
	switch {
	case !connects || len(p.uses) > 0:
	case !p.alive:
		p.finder.options.Unread(p.pid, ReasonEnded)
	case p.problem != nil:
		p.finder.options.Unread(p.pid, fmt.Sprintf("Its TLS library can't be read: %v.", p.problem))
	default:
		p.finder.options.Unread(p.pid, ReasonLibrary)
	}
}

// look attaches probes to a file if it can send data over TLS.
func (p *process) look(path string) {
	file, err := os.Open(path)
	if err != nil {
		return // it ended
	}
	defer file.Close()
	l, err := p.finder.attach(file, p.pid)
	if err != nil {
		p.problem = err
	}
	if l != nil && !slices.Contains(p.uses, l) {
		p.uses = append(p.uses, l)
	}
}

func (p *process) release() {
	for _, l := range p.uses {
		p.finder.release(l, p.pid)
	}
}

// identify says which file it is, and whether it still has a name.
func identify(file *os.File) (v version, named bool, err error) {
	var s unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &s); err != nil {
		return version{}, false, err
	}
	if s.Mode&unix.S_IFMT != unix.S_IFREG {
		return version{}, false, fs.ErrInvalid
	}
	v = version{inode{s.Dev, s.Ino}, s.Size, s.Mtim}
	var t unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &t); err == nil && t.Type == unix.OVERLAYFS_SUPER_MAGIC {
		// Each container has its own device for the same files.
		v.dev = 0
	}
	return v, s.Nlink > 0, nil
}

type attachError struct{ error }

// attach attaches probes to a file for a process, or for no process if pid is
// 0. It returns nil if the file has no TLS library.
func (f *finder) attach(file *os.File, pid int) (*library, error) {
	v, named, err := identify(file)
	if err != nil || v == f.own {
		return nil, nil
	}
	f.mu.Lock()
	k := f.known[v]
	if k == nil {
		if len(f.known) >= maxKnown {
			clear(f.known)
		}
		k = new(inspection)
		f.known[v] = k
	}
	f.mu.Unlock()
	k.once.Do(func() { k.points, k.err = inspect(file) })
	if len(k.points) == 0 {
		return nil, k.err
	}

	f.mu.Lock()
	l := f.files[v.inode]
	if l == nil {
		l = &library{users: make(map[int]bool)}
		f.files[v.inode] = l
	}
	f.mu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.links != nil && l.version != v {
		f.detach(l)
	}
	if l.links == nil {
		// On the VM's own disk, a file can keep its probes for the next process
		// that runs it. A mount has to be free to go away.
		l.version, l.stays = v, v.dev == f.disk && named && f.follows(file, l)
		if l.links, err = f.probe(file, k.points); err != nil {
			f.detach(l)
			return nil, &attachError{fmt.Errorf("attaching a probe failed: %w", err)}
		}
	}
	if pid != 0 {
		l.users[pid] = true
	}
	return l, nil
}

// follows makes sure that the library's probes are removed when its file
// changes or is deleted.
func (f *finder) follows(file *os.File, l *library) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	wd, err := unix.InotifyAddWatch(int(f.changes.Fd()), fmt.Sprintf("/proc/self/fd/%d", file.Fd()), unix.IN_MODIFY|unix.IN_ATTRIB|unix.IN_ONESHOT)
	if err != nil {
		return false
	}
	f.watch[int32(wd)] = l
	return true
}

func (f *finder) probe(file *os.File, points []point) (links []link.Link, err error) {
	ex, err := link.OpenExecutable(fmt.Sprintf("/proc/self/fd/%d", file.Fd()))
	if err != nil {
		return nil, err
	}
	number := uint64(f.last.Add(1) % goProbe)
	for _, p := range points {
		on := ex.Uprobe
		if p.ret {
			on = ex.Uretprobe
		}
		cookie := number | p.result<<16
		if p.result == 0 {
			cookie |= goProbe
		}
		l, err := on("", f.programs[p.probe], &link.UprobeOptions{Address: p.offset, Cookie: cookie})
		if err != nil {
			return links, err
		}
		links = append(links, l)
	}
	return links, nil
}

// release says that a process no longer uses the library.
func (f *finder) release(l *library, pid int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.users, pid)
	if len(l.users) == 0 && !l.stays {
		f.detach(l)
	}
}

// detach removes a library's probes. They stop working at once, but the kernel
// takes long to clean up. l.mu must be held.
func (f *finder) detach(l *library) {
	for _, k := range l.links {
		f.closing.Go(func() { k.Close() })
	}
	l.links = nil
}
