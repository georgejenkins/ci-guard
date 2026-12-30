package lockdown

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// ProbeCommand is the argument that makes the agent's program run Probe.
const ProbeCommand = "probe"

// systemFolders are read by programs that run as root. The job's user must not
// be able to write to any of them.
var systemFolders = []string{
	"/", "/etc", "/etc/sudoers.d", "/etc/cron.d", "/etc/ld.so.conf.d", "/etc/systemd/system", "/etc/polkit-1/rules.d", "/etc/profile.d",
	"/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib/systemd/system", "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib",
	"/usr/share", "/usr/share/dbus-1/system-services", "/usr/share/polkit-1/rules.d", "/usr/share/polkit-1/actions",
	"/usr/local/share/dbus-1", "/opt", "/var/spool/cron", "/var", "/var/lib", "/run", "/run/systemd", "/run/systemd/system", "/boot",
}

// Check tries the known ways to become root, as the job's user. program is this
// program. installer is the process that waits for this one. It runs from a
// folder of the job, and only ends after this.
func Check(ctx context.Context, program string, u User, installer int) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, ProbeCommand)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(strings.Join(rootPrograms(installer), "\n"))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: &syscall.Credential{Uid: u.UID, Gid: u.GID, Groups: u.Groups}}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("the job's user can still become root: %s", strings.ReplaceAll(strings.TrimSpace(string(out)), "\n", "; "))
	}
	return nil
}

// rootPrograms lists the programs that root is running, without those of one
// process.
func rootPrograms(except int) []string {
	var list []string
	namespace := func(pid string) string { s, _ := os.Readlink("/proc/" + pid + "/ns/pid"); return s }
	files, _ := filepath.Glob("/proc/[0-9]*/exe")
	for _, f := range files {
		if filepath.Base(filepath.Dir(f)) == strconv.Itoa(except) {
			continue
		}
		info, err := os.Stat(filepath.Dir(f))
		if err != nil || info.Sys().(*syscall.Stat_t).Uid != 0 {
			continue
		}
		if namespace(filepath.Base(filepath.Dir(f))) != namespace("self") {
			continue // it is in a container, where paths mean something else
		}
		if exe, err := os.Readlink(f); err == nil && !slices.Contains(list, exe) {
			list = append(list, exe)
		}
	}
	return list
}

// Probe returns the ways that this process has to become root. running lists
// the programs that root is running, one on each line.
func Probe(running io.Reader) error {
	data, err := io.ReadAll(running)
	if err != nil {
		return err
	}
	var found []error
	if os.Geteuid() == 0 {
		return errors.New("it is root")
	}
	canWrite := func(path string) bool { return unix.Access(path, unix.W_OK) == nil }
	for _, dir := range systemFolders {
		if canWrite(dir) {
			found = append(found, fmt.Errorf("it can write to %s", dir))
		}
	}
	for exe := range strings.Lines(string(data)) {
		exe = strings.TrimSuffix(exe, "\n")
		if path := replaceable(exe, canWrite); path != "" {
			found = append(found, fmt.Errorf("it can write to %s, so it can replace %s, which root is running", path, exe))
		}
	}
	for _, s := range sockets {
		if canWrite(s) {
			found = append(found, fmt.Errorf("it can use %s", s))
		}
	}
	for _, sudo := range []string{"/usr/bin/sudo", "/usr/bin/sudo.ws", "/usr/lib/cargo/bin/sudo"} {
		if exec.Command(sudo, "-n", "true").Run() == nil {
			found = append(found, fmt.Errorf("%s works", sudo))
		}
	}
	return errors.Join(append(found, setuidPrograms()...)...)
}

// replaceable returns the file or folder that lets this process put another
// program at a path, or nothing.
func replaceable(path string, canWrite func(string) bool) string {
	// A container's programs have paths that mean nothing here.
	child, err := os.Lstat(path)
	if err != nil {
		return ""
	}
	if canWrite(path) {
		return path
	}
	for path != "/" {
		path = filepath.Dir(path)
		dir, err := os.Lstat(path)
		if err != nil {
			return ""
		}
		// In folders such as /tmp, only its owner can replace a file.
		mine := func(i fs.FileInfo) bool { return int(i.Sys().(*syscall.Stat_t).Uid) == os.Getuid() }
		if canWrite(path) && (dir.Mode()&fs.ModeSticky == 0 || mine(child) || mine(dir)) {
			return path
		}
		child = dir
	}
	return ""
}

// setuidPrograms finds programs that still run as root whoever starts them.
func setuidPrograms() (found []error) {
	for _, dir := range []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib/cargo/bin", "/opt"} {
		var st unix.Statfs_t
		if unix.Statfs(dir, &st) != nil || st.Flags&unix.ST_NOSUID != 0 {
			continue
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			path := filepath.Join(dir, e.Name())
			info, err := e.Info()
			if err != nil || info.Mode()&fs.ModeSetuid == 0 || info.Sys().(*syscall.Stat_t).Uid != 0 || slices.Contains(setuid, path) {
				continue
			}
			found = append(found, fmt.Errorf("%s runs as root", path))
		}
	}
	return found
}

// UserOf reads which user a process runs as.
func UserOf(proc string, pid int) (User, error) {
	data, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "status"))
	if err != nil {
		return User{}, err
	}
	ids := make(map[string][]uint32)
	for line := range strings.Lines(string(data)) {
		name, rest, _ := strings.Cut(line, ":")
		if name != "Uid" && name != "Gid" && name != "Groups" {
			continue
		}
		for _, f := range strings.Fields(rest) {
			n, err := strconv.ParseUint(f, 10, 32)
			if err != nil {
				return User{}, err
			}
			ids[name] = append(ids[name], uint32(n))
		}
	}
	if len(ids["Uid"]) != 4 || len(ids["Gid"]) != 4 {
		return User{}, fmt.Errorf("process %d has no user", pid)
	}
	u := User{UID: ids["Uid"][0], GID: ids["Gid"][0], Groups: ids["Groups"]}
	for _, id := range append(ids["Uid"], ids["Gid"]...) {
		if id == 0 {
			u.UID = 0 // one of its other IDs is root's
		}
	}
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return u, err
	}
	for line := range strings.Lines(string(passwd)) {
		if f := strings.Split(strings.TrimSpace(line), ":"); len(f) >= 6 && f[2] == strconv.Itoa(int(ids["Uid"][0])) {
			u.Home = f[5]
		}
	}
	if u.Home == "" {
		return u, fmt.Errorf("the user %d has no home folder", u.UID)
	}
	return u, nil
}
