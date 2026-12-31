// Package builder runs BuildKit without root, so that a job can build images
// without access to Docker's daemon.
//
// BuildKit has its own users, processes and network. Its only way out is a
// cable to the VM, where the firewall sends everything to the gateway.
package builder

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/fetch"
	"github.com/georgejenkins/ci-guard/internal/policy"
)

const (
	// Version is the pinned BuildKit release.
	Version = "v0.35.2"
	sha256  = "4c4f173e211d644cc02b04f6af5701d570888edcc28509e2b2835fa1cff49b67"

	// Interface is the VM's end of the cable.
	Interface = "ci-guard0"
	// These addresses are meant for tests of network devices, so that no
	// service has them.
	hostAddress  = "198.18.0.1"
	guestAddress = "198.18.0.2"

	// InsideCommand is the argument that makes the agent's program run Inside.
	InsideCommand = "builder-inside"
	// ProxyOption turns on BuildKit's proxy.
	ProxyOption = "--proxy"
	// ProxyNetwork is where build steps then find it. BuildKit has it built in.
	ProxyNetwork = "10.89.0.0/16"

	// firstID and countIDs are the VM's IDs for the users in an image. Nothing
	// else uses these.
	firstID  = 1<<31 - 1<<24
	countIDs = 1 << 16

	// socketFD is where systemd puts the first socket.
	socketFD = 3
)

// Resolver is the DNS server that build steps use.
var Resolver = netip.AddrPortFrom(netip.MustParseAddr(hostAddress), 53)

// Download is the request for BuildKit's archive, which each policy that allows
// image builds has to allow.
func Download() policy.HTTPSRule {
	return policy.HTTPSRule{Host: "github.com", Methods: &[]string{"GET"}, Paths: &[]string{downloadPath}}
}

const downloadPath = "/moby/buildkit/releases/download/" + Version + "/buildkit-" + Version + ".linux-amd64.tar.gz"

// Run installs BuildKit in dir, and runs it until it stops. It answers on the
// socket that systemd passed to this process, which must be root. certificates
// is the file with those that BuildKit trusts. With proxy, build steps can only
// use the network through BuildKit's own proxy, whose certificate they trust.
func Run(ctx context.Context, dir, certificates string, proxy bool) error {
	if os.Getenv("LISTEN_FDS") != "1" {
		return errors.New("the builder needs a socket from systemd")
	}
	bin, state := filepath.Join(dir, "bin"), filepath.Join(dir, "state")
	err := fetch.Archive(ctx, http.DefaultClient, "https://github.com"+downloadPath, sha256, bin, func(name string) (string, os.FileMode) {
		if path.Dir(name) != "/bin" {
			return "", 0
		}
		return filepath.Join(bin, path.Base(name)), 0o755
	})
	if err != nil {
		return fmt.Errorf("downloading BuildKit: %w", err)
	}
	if err := errors.Join(os.MkdirAll(state, 0o700), os.Chown(state, firstID, firstID)); err != nil {
		return err
	}

	// Its first process waits until this pipe closes.
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer w.Close()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", InsideCommand)
	if proxy {
		cmd.Args = append(cmd.Args, ProxyOption)
	}
	cmd.Env = []string{"PATH=" + bin + ":/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + state, "SSL_CERT_FILE=" + certificates}
	cmd.Dir = "/"
	cmd.Stdin, cmd.Stdout, cmd.Stderr = r, os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{os.NewFile(socketFD, "socket")}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	ids := []syscall.SysProcIDMap{{HostID: firstID, Size: countIDs}}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS | unix.CLONE_NEWCGROUP,
		UidMappings:                ids,
		GidMappings:                ids,
		GidMappingsEnableSetgroups: true,
		Credential:                 &syscall.Credential{},
		Pdeathsig:                  syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting BuildKit: %w", err)
	}
	r.Close()
	err = connect(ctx, cmd.Process.Pid)
	if err != nil {
		cmd.Process.Kill()
	}
	w.Close()
	return errors.Join(err, cmd.Wait())
}

// connect puts a cable between the VM and the network of a process.
func connect(ctx context.Context, pid int) error {
	return ip(ctx,
		"link add "+Interface+" type veth peer name eth0 netns "+strconv.Itoa(pid),
		"addr add "+hostAddress+"/30 dev "+Interface,
		"link set "+Interface+" up",
	)
}

func ip(ctx context.Context, commands ...string) error {
	for _, c := range commands {
		if out, err := exec.CommandContext(ctx, "ip", strings.Fields(c)...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %s: %w: %s", c, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Inside finishes the set-up as BuildKit's first process, then becomes
// BuildKit.
func Inside(ctx context.Context, dir string, proxy bool) error {
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		return err
	}
	err := ip(ctx,
		"link set lo up",
		"addr add "+guestAddress+"/30 dev eth0",
		"link set eth0 up",
		"route add default via "+hostAddress,
	)
	if err != nil {
		return err
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	if err := unix.Dup2(int(null.Fd()), 0); err != nil {
		return err
	}
	for _, m := range []struct {
		source, target, kind string
		flags                uintptr
	}{
		{"", "/", "", unix.MS_REC | unix.MS_PRIVATE},
		{"proc", "/proc", "proc", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC},
		{"tmpfs", "/run", "tmpfs", unix.MS_NOSUID | unix.MS_NODEV},
		{"tmpfs", "/tmp", "tmpfs", unix.MS_NOSUID | unix.MS_NODEV},
	} {
		if err := unix.Mount(m.source, m.target, m.kind, m.flags, ""); err != nil {
			return fmt.Errorf("mounting %s: %w", m.target, err)
		}
	}
	if err := setResolver(); err != nil {
		return fmt.Errorf("setting the DNS server: %w", err)
	}
	flags, err := unix.FcntlInt(socketFD, unix.F_GETFD, 0)
	if err != nil {
		return err
	}
	if _, err := unix.FcntlInt(socketFD, unix.F_SETFD, flags&^unix.FD_CLOEXEC); err != nil {
		return err
	}
	env := append(os.Environ(), "LISTEN_FDS=1", "LISTEN_PID="+strconv.Itoa(os.Getpid()))
	program := filepath.Join(dir, "bin", "buildkitd")
	args := []string{
		program, "--rootless", "--root=" + filepath.Join(dir, "state"), "--addr=fd://",
		// Build steps share BuildKit's network, which has nothing else in it.
		"--oci-worker-net=host", "--containerd-worker=false",
	}
	if proxy {
		args = append(args, "--proxy-network")
	}
	return unix.Exec(program, args, env)
}

// setResolver replaces /etc/resolv.conf, whose server listens on the VM's
// loopback address. BuildKit copies the file for build steps.
func setResolver() error {
	const file = "/etc/resolv.conf"
	content := []byte("nameserver " + hostAddress + "\n")
	target, err := os.Readlink(file)
	if err == nil {
		// It is a link into /run, which is empty here.
		if !filepath.IsAbs(target) {
			target = filepath.Join("/etc", target)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, content, 0o644)
	}
	const own = "/run/resolv.conf"
	if err := os.WriteFile(own, content, 0o644); err != nil {
		return err
	}
	return unix.Mount(own, file, "", unix.MS_BIND, "")
}
