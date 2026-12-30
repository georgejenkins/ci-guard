package docker

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// inNamespace runs the calling test again with mounts of its own. It reports
// whether this is that copy.
func inNamespace(t *testing.T) bool {
	const env = "CI_GUARD_TEST_NAMESPACE"
	if os.Getenv(env) != "" {
		return true
	}
	if os.Geteuid() != 0 {
		t.Skip("this test needs root; run go test -exec sudo")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), env+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
	return false
}

func TestPins(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	const uid = 12345
	root := t.TempDir()
	for dir := root; dir != "/"; dir = filepath.Dir(dir) {
		if info, _ := os.Stat(dir); info.Mode()&1 == 0 {
			os.Chmod(dir, 0o755) // only this test's own folders
		}
	}
	path := func(name string) string { return filepath.Join(root, name) }
	for _, dir := range []string{"home/work", "tmp/own/x", "tmp/other", "secret", "usr/share", "run"} {
		if err := os.MkdirAll(path(dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, mode := range map[string]os.FileMode{"home/work/file": 0o600, "open": 0o644, "shadow": 0o640, "secret/open": 0o644, "usr/share/file": 0o600} {
		if err := errors.Join(os.WriteFile(path(name), []byte(name), 0o600), os.Chmod(path(name), mode)); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("unix", path("run/docker.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	other, err := net.Listen("unix", path("run/other.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	for link, target := range map[string]string{
		"home/to-shadow": path("shadow"), "home/to-root": "/", "home/to-work": "work", "varrun": "run", "home/to-secret": path("secret"),
	} {
		os.Symlink(target, path(link))
	}
	os.Chmod(path("secret"), 0o700)
	os.Chown(path("tmp/own"), uid, uid)
	os.Chmod(path("tmp"), 0o777|os.ModeSticky)

	p := &Pins{Dir: path("pins"), UID: uid, GID: uid, Folders: []string{path("home")}, Temp: path("tmp"), Readable: []string{path("usr")}, Sockets: []string{path("run/docker.sock")}}
	defer unix.Unmount(path("pins"), unix.MNT_DETACH)
	for _, tt := range []struct {
		name             string
		readOnly, create bool
		want             string // "rw", "ro" or part of the error
	}{
		{name: "home", want: "rw"}, {name: "home/work", want: "rw"}, {name: "home/work", readOnly: true, want: "ro"}, {name: "home/work/file", want: "rw"},
		{name: "home/to-work", want: "rw"}, {name: "home/work/../work", want: "rw"},
		{name: "tmp/own", want: "rw"}, {name: "tmp/own/x", want: "rw"},
		{name: "open", want: "ro"}, {name: "usr", want: "ro"}, {name: "usr/share", want: "ro"},
		{name: "run/docker.sock", want: "rw"}, {name: "varrun/docker.sock", want: "rw"},
		{name: "home/new/a/b", create: true, want: "rw"}, {name: "home/to-work/new", create: true, want: "rw"}, {name: "tmp/own/new", create: true, want: "rw"}, {name: "tmp/new/x", create: true, want: "rw"},

		{name: "home/missing", want: "no such file"},
		{name: "shadow", want: "can't be mounted into"}, {name: "home/to-shadow", want: "can't be mounted into"}, {name: "home/to-root", want: "can't be mounted into"},
		{name: "home/to-root/etc", want: "can't be mounted into"}, {name: "home/../secret", want: "can't be mounted into"},
		{name: "secret/open", readOnly: true, want: "can't be mounted into"}, {name: "home/to-secret/open", want: "can't be mounted into"},
		{name: "usr/share/file", want: "can't be mounted into"},
		{name: ".", want: "can't be mounted into"}, {name: "tmp", want: "can't be mounted into"}, {name: "tmp/other", want: "can't be mounted into"},
		{name: "run", readOnly: true, want: "can't be mounted into"}, {name: "run/other.sock", want: "can't be mounted into"},
		{name: "new", create: true, want: "can't create"}, {name: "home/to-root/ci-guard-new", create: true, want: "can't create"}, {name: "tmp/other/new", create: true, want: "can't create"},
		{name: "home/to-secret/new", create: true, want: "can't create"},
	} {
		pinned, readOnly, err := p.Pin(root+"/"+tt.name, tt.readOnly, tt.create)
		if err != nil {
			if !strings.Contains(err.Error(), tt.want) || !errors.As(err, new(refused)) {
				t.Errorf("%s: %v", tt.name, err)
			}
			continue
		}
		if readOnly != (tt.want == "ro") || (tt.want != "ro" && tt.want != "rw") {
			t.Errorf("%s: readOnly is %v, want %s", tt.name, readOnly, tt.want)
			continue
		}
		a, errA := os.Stat(root + "/" + tt.name)
		b, errB := os.Stat(pinned)
		if errA != nil || errB != nil || !os.SameFile(a, b) {
			t.Errorf("%s: %s leads elsewhere (%v, %v)", tt.name, pinned, errA, errB)
		}
		var fs unix.Statfs_t
		if err := unix.Statfs(pinned, &fs); err != nil || fs.Flags&unix.ST_NOSUID == 0 || fs.Flags&unix.ST_NODEV == 0 || (fs.Flags&unix.ST_RDONLY != 0) != readOnly {
			t.Errorf("%s: mounted with the flags %x (%v)", tt.name, fs.Flags, err)
		}
		if strings.Contains(tt.name, "new") {
			if s := a.Sys().(*syscall.Stat_t); s.Uid != uid || s.Gid != uid {
				t.Errorf("%s: owned by %d:%d", tt.name, s.Uid, s.Gid)
			}
		}
	}
	for _, bad := range []string{"", "relative", "/proc/self/root/etc", "/proc/self/exe", "/proc/version", "/dev/null", "/sys/kernel/mm/transparent_hugepage/enabled"} {
		if got, _, err := p.Pin(bad, true, true); err == nil {
			t.Errorf("%q: %s", bad, got)
		}
	}

	// The second path doesn't change when the first one does.
	pinned, _, err := p.Pin(path("home/work"), false, false)
	if err != nil {
		t.Fatal(err)
	}
	again, _, _ := p.Pin(path("home/work"), false, false)
	os.Rename(path("home/work"), path("home/moved"))
	os.Symlink("/", path("home/work"))
	if data, err := os.ReadFile(filepath.Join(pinned, "file")); err != nil || string(data) != "home/work/file" || again != pinned {
		t.Errorf("got %q, %v; %s and %s", data, err, pinned, again)
	}
	if got, _, err := p.Pin(path("home/work"), false, false); err == nil {
		t.Errorf("the link that replaced it: %s", got)
	}
}
