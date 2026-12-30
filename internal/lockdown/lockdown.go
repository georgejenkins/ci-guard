// Package lockdown takes away every way that a build step has to become root,
// so that it can't switch off what runs beside it.
//
// It undoes nothing, because each VM runs one job.
package lockdown

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// User is the account that runs the job's steps.
type User struct {
	UID, GID uint32
	Groups   []uint32
	Home     string
}

// readOnly are folders that root's programs use. On hosted runners, any step
// can write to large parts of them.
var readOnly = []string{"/usr", "/opt"}

// writable are tool folders inside them that builds install more into. Nothing
// that runs as root uses them.
var writable = []string{
	"/opt/hostedtoolcache", "/opt/pipx", "/opt/pipx_bin",
	"/usr/share/dotnet", "/usr/share/miniconda", "/usr/share/swift",
	"/usr/local/share/vcpkg", "/usr/local/lib/android", "/usr/local/.ghcup",
}

// ToolFolders returns the folders of tools that a job can change.
func ToolFolders() []string { return slices.Clone(writable) }

// setuid are programs that need root for a moment and are safe to leave. They
// let steps run containers without root.
var setuid = []string{"/usr/bin/newuidmap", "/usr/bin/newgidmap", "/usr/bin/fusermount3"}

// dangerous are groups whose members can become root.
var dangerous = []string{"root", "disk", "kmem", "lxd", "incus", "incus-admin", "libvirt"}

// sockets of services that can start a program as root.
var sockets = []string{
	"/run/containerd/containerd.sock", "/run/podman/podman.sock", "/run/crio/crio.sock", "/run/buildkit/buildkitd.sock",
	"/run/libvirt/libvirt-sock", "/var/snap/lxd/common/lxd/unix.socket", "/var/lib/incus/unix.socket",
}

const sudoMessage = `#!/bin/sh
echo "ci-guard: this job's policy doesn't allow sudo." >&2
exit 1
`

// Apply locks the VM down. If one part fails, it still does the others.
// Docker's own socket is up to the caller.
func Apply(ctx context.Context, u User) error {
	if u.UID == 0 {
		return errors.New("the job runs as root")
	}
	errs := []error{checkGroups(u)}
	for name, value := range map[string]int{
		// Only a parent may then read a process's memory, so a step can't read
		// that of the runner, which holds the job's secrets.
		"kernel/yama/ptrace_scope": 1,
	} {
		errs = append(errs, raise(name, value))
	}
	// Root's scheduled jobs can use programs from folders that steps write to.
	// These services may not exist.
	exec.CommandContext(ctx, "systemctl", "stop", "cron.service", "anacron.service", "atd.service").Run()

	for _, f := range []func(User) error{closeSockets, closeEtc, moveNPM, removeSudo, closeMounts} {
		errs = append(errs, f(u))
	}
	return errors.Join(errs...)
}

func checkGroups(u User) error {
	data, err := os.ReadFile("/etc/group")
	if err != nil {
		return err
	}
	for line := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 3 || !slices.Contains(dangerous, f[0]) {
			continue
		}
		id, err := strconv.ParseUint(f[2], 10, 32)
		if err == nil && (uint32(id) == u.GID || slices.Contains(u.Groups, uint32(id))) {
			return fmt.Errorf("the job's user is in the group %s, whose members can become root", f[0])
		}
	}
	return nil
}

// raise sets a kernel setting to value, unless it is higher already.
func raise(name string, value int) error {
	file := "/proc/sys/" + name
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if n, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && n >= value {
		return nil
	}
	return os.WriteFile(file, []byte(strconv.Itoa(value)), 0)
}

func closeSockets(User) error {
	for _, s := range sockets {
		err := errors.Join(os.Lchown(s, 0, 0), os.Chmod(s, 0o600))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// closeEtc makes sure that the job's user can't change the system's settings.
func closeEtc(u User) error {
	return filepath.WalkDir("/etc", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // the permissions of a link's target count
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		s, mode := info.Sys().(*syscall.Stat_t), info.Mode()
		own := s.Uid == u.UID
		group := s.Gid == u.GID || slices.Contains(u.Groups, s.Gid)
		if own {
			if err := os.Chown(path, 0, -1); err != nil {
				return err
			}
		}
		if own || mode.Perm()&0o002 != 0 || (group && mode.Perm()&0o020 != 0) {
			return os.Chmod(path, mode&^0o022)
		}
		return nil
	})
}

// moveNPM lets npm install -g go on working. It normally writes to /usr/local.
func moveNPM(u User) error {
	const dir = "/usr/local/etc"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, "npmrc"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "\nprefix=%s\n", NPMPrefix(u.Home))
	return errors.Join(err, f.Close())
}

// NPMPrefix is where npm install -g puts packages. Their programs are in the
// folder bin inside it.
func NPMPrefix(home string) string { return filepath.Join(home, ".ci-guard-npm") }

// removeSudo leaves nobody who may use sudo.
func removeSudo(User) error {
	const file = "/etc/sudoers"
	if _, err := os.Stat(file); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := replace(file, []byte("# Written by ci-guard, because the policy doesn't allow sudo.\nroot ALL=(ALL:ALL) ALL\n"), 0o440); err != nil {
		return err
	}
	// sudo's own message would be about a password.
	return replace("/usr/local/bin/sudo", []byte(sudoMessage), 0o755)
}

// replace writes a file in one step.
func replace(file string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(file), ".ci-guard-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err := errors.Join(err, f.Chmod(mode), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), file)
}

// closeMounts makes the system's folders read-only, and stops programs from
// getting more rights than whoever starts them.
func closeMounts(User) error {
	// Nothing changes for a folder that isn't there. Links would lead
	// elsewhere.
	isDir := func(path string) bool {
		info, err := os.Lstat(path)
		return err == nil && info.IsDir()
	}
	bind := func(path string, flags uintptr) error {
		if err := unix.Mount(path, path, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("mounting %s: %w", path, err)
		}
		// Otherwise the exceptions below would appear under this mount too.
		if err := unix.Mount("", path, "", unix.MS_PRIVATE, ""); err != nil {
			return fmt.Errorf("mounting %s: %w", path, err)
		}
		if err := unix.Mount("", path, "", unix.MS_REMOUNT|unix.MS_BIND|flags, ""); err != nil {
			return fmt.Errorf("mounting %s: %w", path, err)
		}
		return nil
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	for _, m := range parseMounts(mounts) {
		// This includes installed snaps, which can bring their own sudo. A
		// container's root user can create devices in folders that it shares.
		want := m.flags | unix.MS_NOSUID
		if m.path != "/dev" && !strings.HasPrefix(m.path, "/dev/") {
			want |= unix.MS_NODEV
		}
		if m.flags == want {
			continue
		}
		err := unix.Mount("", m.path, "", unix.MS_REMOUNT|unix.MS_BIND|want, "")
		if err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("changing the mount %s: %w", m.path, err)
		}
	}
	for _, path := range readOnly {
		if !isDir(path) {
			continue
		}
		// First the exceptions, as they are now.
		var keep []string
		for _, w := range writable {
			if strings.HasPrefix(w, path+"/") && isDir(w) {
				keep = append(keep, w)
			}
		}
		fds := make(map[string]int)
		for _, w := range append(slices.Clone(keep), setuid...) {
			if !strings.HasPrefix(w, path+"/") {
				continue
			}
			fd, err := unix.OpenTree(unix.AT_FDCWD, w, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_SYMLINK_NOFOLLOW)
			if errors.Is(err, unix.ENOENT) {
				continue
			} else if err != nil {
				return fmt.Errorf("opening %s: %w", w, err)
			}
			defer unix.Close(fd)
			fds[w] = fd
		}
		if err := bind(path, unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV); err != nil {
			return err
		}
		for w, fd := range fds {
			if err := unix.MoveMount(fd, "", unix.AT_FDCWD, w, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
				return fmt.Errorf("mounting %s: %w", w, err)
			}
			flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV)
			if slices.Contains(setuid, w) {
				flags = unix.MS_RDONLY | unix.MS_NODEV
			}
			if err := unix.Mount("", w, "", unix.MS_REMOUNT|unix.MS_BIND|flags, ""); err != nil {
				return fmt.Errorf("mounting %s: %w", w, err)
			}
		}
	}
	return nil
}

type mount struct {
	path  string
	flags uintptr
}

// parseMounts reads /proc/self/mountinfo.
func parseMounts(data []byte) (list []mount) {
	names := map[string]uintptr{
		"ro": unix.MS_RDONLY, "nosuid": unix.MS_NOSUID, "nodev": unix.MS_NODEV, "noexec": unix.MS_NOEXEC,
		"noatime": unix.MS_NOATIME, "nodiratime": unix.MS_NODIRATIME, "relatime": unix.MS_RELATIME, "nosymfollow": unix.MS_NOSYMFOLLOW,
	}
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for line := range bytes.Lines(data) {
		f := strings.Fields(string(line))
		if len(f) < 6 {
			continue
		}
		m := mount{path: unescape.Replace(f[4])}
		for o := range strings.SplitSeq(f[5], ",") {
			m.flags |= names[o]
		}
		list = append(list, m)
	}
	return list
}
