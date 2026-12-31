package source

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "protocol.file.allow=always", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %s: %v\n%s", args, err, out)
	}
}

func put(t *testing.T, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func paths(list []Change) []string {
	var out []string
	for _, c := range list {
		out = append(out, c.Path)
	}
	slices.Sort(out)
	return out
}

// Compares with what git itself finds, for each version of its format.
func TestChanged(t *testing.T) {
	for _, test := range []struct{ name, format, version string }{
		{"version 2", "sha1", "2"}, {"version 4", "sha1", "4"}, {"SHA-256", "sha256", "2"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			git(t, dir, "init", "-q", "--object-format="+test.format)
			git(t, dir, "config", "index.version", test.version)
			files := []string{"a.txt", "b", "dir/c.go", "dir/deep/a long name with spaces.txt", "dir/deep/ä.txt", "gone", "moved", "owner", "same", "sneaky", "z/z"}
			for _, f := range files {
				put(t, filepath.Join(dir, f), "content of "+f)
			}
			if err := os.Symlink("a.txt", filepath.Join(dir, "link")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("a.txt", filepath.Join(dir, "other link")); err != nil {
				t.Fatal(err)
			}
			git(t, dir, "add", ".")
			git(t, dir, "commit", "-qm", "x")

			index := filepath.Join(dir, ".git/index")
			tree, err := Open(dir, index)
			if err != nil {
				t.Fatal(err)
			}
			if got := tree.Paths(); len(got) != len(files)+2 {
				t.Fatalf("got %q", got)
			}
			// Even before the first look at the files, a change shows.
			put(t, filepath.Join(dir, "b"), "changed at once")
			if got := paths(tree.Changed()); !slices.Equal(got, []string{"b"}) {
				t.Errorf("at first: %q", got)
			}
			if got := tree.Changed(); len(got) != 0 {
				t.Errorf("nothing changed, but got %q", got)
			}

			before := time.Now().Add(-time.Second)
			put(t, filepath.Join(dir, "dir/c.go"), "changed")
			put(t, filepath.Join(dir, "same"), "content of same")
			put(t, filepath.Join(dir, "new"), "not in the index")
			os.Remove(filepath.Join(dir, "gone"))
			os.Rename(filepath.Join(dir, "z"), filepath.Join(dir, "y"))
			os.Chmod(filepath.Join(dir, "owner"), 0o600)
			// Another file with the same size and time in its place.
			sneaky := filepath.Join(dir, "sneaky")
			info, _ := os.Stat(sneaky)
			put(t, sneaky, "CONTENT of sneaky")
			os.Chtimes(sneaky, info.ModTime(), info.ModTime())
			os.Remove(filepath.Join(dir, "link"))
			os.Symlink("b", filepath.Join(dir, "link"))
			changes := tree.Changed()
			if got, want := paths(changes), []string{"dir/c.go", "gone", "link", "sneaky", "z/z"}; !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
			for _, c := range changes {
				if missing := c.Path == "gone" || c.Path == "z/z"; missing != c.Time.IsZero() || (!missing && c.Time.Before(before)) {
					t.Errorf("%s changed at %v", c.Path, c.Time)
				}
			}
			if got := tree.Changed(); len(got) != 0 {
				t.Errorf("reported again: %q", got)
			}
		})
	}
}

func TestSubmodule(t *testing.T) {
	root := t.TempDir()
	lib, app := filepath.Join(root, "lib"), filepath.Join(root, "work", "app")
	put(t, filepath.Join(lib, "lib.c"), "x")
	git(t, lib, "init", "-q")
	git(t, lib, "add", ".")
	git(t, lib, "commit", "-qm", "x")
	put(t, filepath.Join(app, "main.c"), "x")
	git(t, app, "init", "-q")
	git(t, app, "submodule", "--quiet", "add", lib, "third/lib")
	git(t, app, "add", ".")
	index := filepath.Join(app, ".git/modules/third/lib/index")
	dir := WorkTree(app, index)
	if dir != filepath.Join(app, "third/lib") {
		t.Fatalf("got %q", dir)
	}
	tree, err := Open(dir, index)
	if err != nil || !slices.Equal(tree.Paths(), []string{"lib.c"}) {
		t.Errorf("got %v, %v", tree, err)
	}
	tree, err = Open(app, filepath.Join(app, ".git/index"))
	if err != nil || !slices.Equal(tree.Paths(), []string{".gitmodules", "main.c"}) {
		t.Errorf("got %v, %v", tree, err)
	}
	if got := WorkTree(filepath.Join(root, "work", "other"), index); got != "" {
		t.Errorf("a work tree outside the workspace: %q", got)
	}
	for _, index := range []string{"/w/a/index", "/w/a/.git/HEAD", "/w/.git/worktrees/x/index"} {
		if got := WorkTree("/w", index); got != "" {
			t.Errorf("%s: %q", index, got)
		}
	}
}

func TestSparse(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "in/a"), "x")
	put(t, filepath.Join(dir, "out/b"), "x")
	git(t, dir, "init", "-q")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-qm", "x")
	for _, args := range [][]string{{"--no-sparse-index"}, {"--sparse-index"}} {
		git(t, dir, append(append([]string{"sparse-checkout", "set"}, args...), "in")...)
		tree, err := Open(dir, filepath.Join(dir, ".git/index"))
		if err != nil || !slices.Equal(tree.Paths(), []string{"in/a"}) || len(tree.Changed()) != 0 {
			t.Errorf("%s: got %v, %v", args, tree, err)
		}
	}
	git(t, dir, "sparse-checkout", "disable")
	git(t, dir, "update-index", "--split-index")
	if _, err := Open(dir, filepath.Join(dir, ".git/index")); err != errSplit {
		t.Errorf("a split index: %v", err)
	}
}

// A step can put anything where the index should be.
func TestHostileIndex(t *testing.T) {
	dir := t.TempDir()
	index := filepath.Join(dir, "index")
	if err := os.Symlink("/etc/passwd", index); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, index); err == nil {
		t.Error("followed a link")
	}
	os.Remove(index)
	if out, err := exec.Command("mkfifo", index).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := Open(dir, index); err == nil {
		t.Error("read a pipe")
	}
	os.Remove(index)
	for _, s := range []string{"", "DIRC", "DIRC\x00\x00\x00\x02\xff\xff\xff\xff" + strings.Repeat("\x00", 100), "DIRC\x00\x00\x00\x09\x00\x00\x00\x00" + strings.Repeat("\x00", 20)} {
		put(t, index, s)
		if _, err := Open(dir, index); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func FuzzIndex(f *testing.F) {
	dir := f.TempDir()
	for _, args := range [][]string{{"init", "-q"}, {"config", "index.version", "4"}} {
		if err := exec.Command("git", append([]string{"-C", dir}, args...)...).Run(); err != nil {
			f.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(dir, "a"), nil, 0o644)
	os.WriteFile(filepath.Join(dir, "ab"), nil, 0o644)
	exec.Command("git", "-C", dir, "add", ".").Run()
	data, err := os.ReadFile(filepath.Join(dir, ".git/index"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Fuzz(func(_ *testing.T, data []byte) { parseIndex(data) })
}
