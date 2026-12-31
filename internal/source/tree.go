package source

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	maxIndex = 128 << 20
	// maxFiles is how many files are compared in one work tree.
	maxFiles = 200000
	// maxHash is the largest file whose content is compared. Larger ones count
	// as changed if their size or time is another.
	maxHash = 256 << 20
)

// stamp tells whether a file may have been changed. Only the kernel sets
// changed, so a program can't hide a change by resetting the other time.
type stamp struct {
	changed, modified int64 // nanoseconds since 1970
	inode             uint64
	size              int64
}

// file is a file that git checked out.
type file struct {
	entry
	known bool // stamp is from this package, not from the index
}

// Tree is a work tree and the files that git put in it.
type Tree struct {
	Dir   string
	files []*file
}

// Change is a file that differs from what git put there.
type Change struct {
	Path string // relative to the tree
	// Time is when it last changed, or zero if it is gone.
	Time time.Time
}

// Open returns the work tree in dir that belongs to a git index. Both can be in
// the hands of someone hostile.
func Open(dir, index string) (*Tree, error) {
	data, err := read(index, maxIndex)
	if err != nil {
		return nil, err
	}
	list, err := parseIndex(data)
	if err != nil {
		return nil, err
	}
	t := &Tree{Dir: dir}
	for _, e := range list {
		if len(t.files) == maxFiles {
			return t, fmt.Errorf("only the first %d of %d files are watched", maxFiles, len(list))
		}
		if filepath.IsLocal(e.path) {
			t.files = append(t.files, &file{entry: e})
		}
	}
	return t, nil
}

// Paths lists the files, relative to the tree.
func (t *Tree) Paths() []string {
	out := make([]string, len(t.files))
	for i, f := range t.files {
		out[i] = f.path
	}
	return out
}

// Changed returns the files that aren't as git left them. It forgets those, so
// that it returns each only once.
func (t *Tree) Changed() (list []Change) {
	var left []*file
	for _, f := range t.files {
		if c, ok := f.check(t.Dir); ok {
			list = append(list, c)
		} else {
			left = append(left, f)
		}
	}
	t.files = left
	return list
}

func (f *file) check(dir string) (c Change, changed bool) {
	c.Path = f.path
	name := filepath.Join(dir, f.path)
	info, err := os.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return c, true
	} else if err != nil {
		return c, false
	}
	now := stampOf(info)
	if f.same(now) {
		f.stamp, f.known = now, true
		return c, false
	}
	c.Time = time.Unix(0, now.changed)
	var content []byte
	sum := f.newHash()
	switch {
	case f.link && info.Mode()&fs.ModeSymlink != 0:
		link, err := os.Readlink(name)
		if err != nil {
			return c, true
		}
		content = []byte(link)
		fmt.Fprintf(sum, "blob %d\x00%s", len(content), content)
	case !f.link && info.Mode().IsRegular() && now.size <= maxHash:
		if err := hashFile(sum, name, now.size); err != nil {
			return c, true
		}
	default:
		return c, true
	}
	if !bytes.Equal(sum.Sum(nil), f.hash) {
		return c, true
	}
	// Someone wrote the same content again, or changed its owner.
	f.stamp, f.known = now, true
	return c, false
}

// same reports whether a file is as it was.
func (f *file) same(now stamp) bool {
	if f.known {
		return now == f.stamp
	}
	// The index has only the lower half of some numbers. Its times may lack
	// the fraction of a second.
	was, mod := f.stamp, now.modified
	if was.modified%1e9 == 0 {
		mod -= mod % 1e9
	}
	return was.modified != 0 && was.modified == mod && was.size == int64(uint32(now.size)) && was.inode == uint64(uint32(now.inode))
}

func (f *file) newHash() hash.Hash {
	if len(f.hash) == sha256.Size {
		return sha256.New()
	}
	return sha1.New()
}

func stampOf(info fs.FileInfo) stamp {
	s := info.Sys().(*syscall.Stat_t)
	return stamp{changed: s.Ctim.Nano(), modified: s.Mtim.Nano(), inode: s.Ino, size: s.Size}
}

// open opens a regular file. Anything else could block or lead elsewhere.
func open(name string) (*os.File, int64, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s isn't a file", name)
	}
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, info.Size(), nil
}

func hashFile(sum hash.Hash, name string, size int64) error {
	f, _, err := open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	fmt.Fprintf(sum, "blob %d\x00", size)
	_, err = io.Copy(sum, io.LimitReader(f, size+1))
	return err
}

func read(name string, limit int64) ([]byte, error) {
	f, size, err := open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if size > limit {
		return nil, fmt.Errorf("%s is too large", name)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// WorkTree returns the work tree that a git index belongs to, or an empty
// string if it isn't in root.
func WorkTree(root, index string) string {
	dir := filepath.Dir(index)
	switch {
	case filepath.Base(index) != "index":
		return ""
	case filepath.Base(dir) == ".git":
		dir = filepath.Dir(dir)
	case strings.Contains(dir, "/.git/modules/"):
		// A submodule's work tree is elsewhere.
		data, err := read(filepath.Join(dir, "config"), 1<<20)
		if err != nil {
			return ""
		}
		tree := ""
		for line := range strings.Lines(string(data)) {
			if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "worktree" {
				tree = strings.TrimSpace(v)
			}
		}
		if tree == "" {
			return ""
		}
		if !filepath.IsAbs(tree) {
			tree = filepath.Join(dir, tree)
		}
		dir = tree
	default:
		return ""
	}
	if rel, err := filepath.Rel(root, dir); err != nil || !filepath.IsLocal(rel) {
		return ""
	}
	return dir
}
