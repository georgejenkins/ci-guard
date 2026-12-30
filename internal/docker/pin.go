package docker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Pins gives the VM's files and folders a second path, for mounts into
// containers. A container has root's rights to what it mounts, so a job may
// only use what root's programs don't rely on. Docker looks up a path when the
// container starts, and until then the job could make its own path lead
// elsewhere.
type Pins struct {
	// Dir holds the second paths. Only root may be able to open it.
	Dir string
	// UID and GID are the job's user.
	UID, GID uint32
	// Folders hold only the job's own files.
	Folders []string
	// Temp is where each user has their own files and folders.
	Temp string
	// Readable folders have nothing secret. Containers can't change them.
	Readable []string
	// Sockets are what a container may connect to.
	Sockets []string

	mu   sync.Mutex
	made map[pinKey]string
}

type pinKey struct {
	path     string
	dev, ino uint64
	readOnly bool
}

func (p *Pins) prepare() error {
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return err
	}
	// Nothing else needs to see the mounts in here.
	return errors.Join(unix.Mount(p.Dir, p.Dir, "", unix.MS_BIND, ""), unix.Mount("", p.Dir, "", unix.MS_PRIVATE, ""))
}

// Pin returns the second path. nowReadOnly is set if the first one was
// readOnly or has to be.
func (p *Pins) Pin(path string, readOnly, create bool) (pinned string, nowReadOnly bool, err error) {
	if !strings.HasPrefix(path, "/") {
		return "", false, refusef("%q can't be mounted, because it isn't a full path", path)
	}
	fd, err := open(unix.AT_FDCWD, path)
	if errors.Is(err, unix.ENOENT) && create {
		fd, err = p.create(path)
	}
	if err != nil {
		if errors.As(err, new(refused)) {
			return "", false, err
		}
		return "", false, refusef("%s can't be mounted: %v", path, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", false, err
	}
	real, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return "", false, err
	}
	ok, readable := p.allows(real, &st)
	if !ok {
		if real != path {
			path += " (" + real + ")"
		}
		return "", false, refusef("%s can't be mounted into a container. A job can mount its home folder, tool folders and its own folders in %s, and can read files that are open to everyone", path, p.Temp)
	}
	readOnly = readOnly || readable
	p.mu.Lock()
	defer p.mu.Unlock()
	key := pinKey{real, st.Dev, st.Ino, readOnly}
	if target := p.made[key]; target != "" {
		return target, readOnly, nil
	}
	if p.made == nil {
		if err := p.prepare(); err != nil {
			return "", false, err
		}
		p.made = make(map[pinKey]string)
	}
	target := filepath.Join(p.Dir, strconv.Itoa(len(p.made)))
	if err := mountAt(fd, target, st.Mode&unix.S_IFMT == unix.S_IFDIR, readOnly); err != nil {
		return "", false, fmt.Errorf("mounting %s: %w", path, err)
	}
	p.made[key] = target
	return target, readOnly, nil
}

// open doesn't follow the links in /proc, which can lead out of any folder.
func open(dir int, path string) (int, error) {
	return unix.Openat2(dir, path, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_MAGICLINKS})
}

// create makes the folders that are missing from a path, as Docker does.
func (p *Pins) create(path string) (int, error) {
	parent, missing := path, []string(nil)
	fd, err := -1, error(unix.ENOENT)
	for errors.Is(err, unix.ENOENT) && parent != "/" {
		missing = append(missing, filepath.Base(parent))
		parent = filepath.Dir(parent)
		fd, err = open(unix.AT_FDCWD, parent)
	}
	if err != nil {
		return -1, err
	}
	real, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	if !p.owns(real) && real != p.Temp {
		unix.Close(fd)
		return -1, refusef("%s doesn't exist, and this job can't create it", path)
	}
	for _, name := range slices.Backward(missing) {
		err := unix.Mkdirat(fd, name, 0o755)
		made := err == nil
		if errors.Is(err, unix.EEXIST) {
			err = nil
		}
		next := -1
		if err == nil {
			next, err = unix.Openat2(fd, name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC | unix.O_DIRECTORY, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
		}
		unix.Close(fd)
		if err == nil && made {
			err = unix.Fchownat(next, "", int(p.UID), int(p.GID), unix.AT_EMPTY_PATH)
		}
		if err != nil {
			if next >= 0 {
				unix.Close(next)
			}
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

func inside(path, folder string) bool {
	return path == folder || strings.HasPrefix(path, folder+"/")
}

// owns reports whether a path is among the job's own files.
func (p *Pins) owns(real string) bool {
	if slices.ContainsFunc(p.Folders, func(f string) bool { return inside(real, f) }) {
		return true
	}
	rest, ok := strings.CutPrefix(real, p.Temp+"/")
	if !ok {
		return false
	}
	// Only its owner can move something that is directly in this folder.
	top, _, _ := strings.Cut(rest, "/")
	var st unix.Stat_t
	return unix.Lstat(p.Temp+"/"+top, &st) == nil && st.Uid == p.UID
}

// allows reports whether a container may mount a file, and if it may only read
// it.
func (p *Pins) allows(real string, st *unix.Stat_t) (ok, readOnly bool) {
	kind := st.Mode & unix.S_IFMT
	switch {
	case kind == unix.S_IFSOCK && slices.Contains(p.Sockets, real), p.owns(real):
		return true, false
	case kind == unix.S_IFREG && st.Mode&0o004 != 0 && reachable(real):
		// The answers of these depend on who asks, or change the VM.
		return !slices.ContainsFunc([]string{"/proc", "/sys", "/dev", "/run"}, func(f string) bool { return inside(real, f) }), true
	case kind == unix.S_IFDIR:
		return slices.ContainsFunc(p.Readable, func(f string) bool { return inside(real, f) }), true
	}
	return false, false
}

// reachable reports whether everyone can open the folders that a file is in.
func reachable(file string) bool {
	for dir := filepath.Dir(file); dir != "/"; dir = filepath.Dir(dir) {
		var st unix.Stat_t
		if unix.Lstat(dir, &st) != nil || st.Mode&0o001 == 0 {
			return false
		}
	}
	return true
}

// mountAt mounts what fd leads to at a new path.
func mountAt(fd int, target string, dir, readOnly bool) error {
	tree, err := unix.OpenTree(fd, "", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_EMPTY_PATH|unix.AT_RECURSIVE)
	if err != nil {
		return err
	}
	defer unix.Close(tree)
	attr := &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV, Propagation: unix.MS_PRIVATE}
	if readOnly {
		attr.Attr_set |= unix.MOUNT_ATTR_RDONLY
	}
	if err := unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, attr); err != nil {
		return err
	}
	if dir {
		err = os.Mkdir(target, 0o700)
	} else {
		err = os.WriteFile(target, nil, 0o600)
	}
	if err != nil {
		return err
	}
	return unix.MoveMount(tree, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH)
}
