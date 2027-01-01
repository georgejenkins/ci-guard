package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// javaTrust finds out whether a Java program accepts the gateway's
// certificates. Each Java has its own list. Those that are packages of the
// system follow the system's list, and those that a job downloads don't.
type javaTrust struct {
	proc string // where /proc is
	// steps is a process with the network of the job's steps, and group the
	// folder of their control group.
	steps int
	group string
	// certificate is the one to look for, as it is in such lists.
	certificate []byte
}

func newJavaTrust(proc string, steps int, group, certificate string) (*javaTrust, error) {
	block, _ := pem.Decode([]byte(certificate))
	if block == nil {
		return nil, errors.New("the gateway's certificate can't be read")
	}
	return &javaTrust{proc: proc, steps: steps, group: group, certificate: block.Bytes}, nil
}

// trusts reports whether the program that opened a connection accepts the
// gateway's certificates. If that isn't known, it says no.
func (j *javaTrust) trusts(client, server netip.AddrPort) bool {
	inode, err := j.socket(client, server)
	if err != nil {
		return false
	}
	data, err := os.ReadFile(filepath.Join(j.group, "cgroup.procs"))
	if err != nil {
		return false
	}
	for _, pid := range strings.Fields(string(data)) {
		dir := filepath.Join(j.proc, pid)
		if !hasSocket(dir, inode) {
			continue
		}
		// A program can share its connections with those that it starts.
		if stores := storesOf(dir); len(stores) > 0 {
			return !slices.ContainsFunc(stores, func(name string) bool { return !contains(filepath.Join(dir, "root"), name, j.certificate) })
		}
	}
	return false
}

// socket returns the number of the socket at the program's end.
func (j *javaTrust) socket(client, server netip.AddrPort) (inode string, err error) {
	// Java uses IPv6 sockets for IPv4 too.
	for _, name := range []string{"tcp6", "tcp"} {
		local, remote := procAddress(client, name == "tcp6"), procAddress(server, name == "tcp6")
		if local == "" || remote == "" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(j.proc, strconv.Itoa(j.steps), "net", name))
		if errors.Is(err, os.ErrNotExist) {
			continue // there is no IPv6
		} else if err != nil {
			return "", err
		}
		for line := range strings.Lines(string(data)) {
			if f := strings.Fields(line); len(f) > 9 && f[1] == local && f[2] == remote {
				return f[9], nil
			}
		}
	}
	return "", errors.New("no program has the connection")
}

// procAddress writes an address as /proc/net/tcp does, or returns nothing if it
// can't be there.
func procAddress(a netip.AddrPort, six bool) string {
	var b []byte
	switch ip := a.Addr().Unmap(); {
	case six:
		all := ip.As16()
		b = all[:]
	case ip.Is4():
		b = ip.AsSlice()
	default:
		return ""
	}
	for i := 0; i < len(b); i += 4 {
		binary.BigEndian.PutUint32(b[i:], binary.NativeEndian.Uint32(b[i:]))
	}
	return fmt.Sprintf("%s:%04X", strings.ToUpper(hex.EncodeToString(b)), a.Port())
}

func hasSocket(dir, inode string) bool {
	entries, err := os.ReadDir(filepath.Join(dir, "fd"))
	if err != nil {
		return false
	}
	for _, e := range entries {
		if to, _ := os.Readlink(filepath.Join(dir, "fd", e.Name())); to == "socket:["+inode+"]" {
			return true
		}
	}
	return false
}

// javaLibrary is the file of Java itself, which each Java program has loaded.
const javaLibrary = "/libjvm.so"

// storeOption sets another list of certificates.
var storeOption = regexp.MustCompile(`-Djavax\.net\.ssl\.trustStore=([^\s"'\x00]*)`)

// storesOf returns the lists of certificates that a Java program uses, as paths
// in its own file system. It returns nothing for other programs.
func storesOf(dir string) (names []string) {
	maps, err := os.ReadFile(filepath.Join(dir, "maps"))
	if err != nil {
		return nil
	}
	library := ""
	for line := range strings.Lines(string(maps)) {
		if i := strings.IndexByte(line, '/'); i >= 0 && strings.HasSuffix(strings.TrimSpace(line), javaLibrary) {
			library = strings.TrimSpace(line[i:])
			break
		}
	}
	if library == "" {
		return nil
	}
	options, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil {
		return nil
	}
	// Java also reads options from these variables. Nothing of them is kept.
	environ, err := os.ReadFile(filepath.Join(dir, "environ"))
	if err != nil {
		return nil
	}
	for v := range bytes.SplitSeq(environ, []byte{0}) {
		switch name, value, _ := bytes.Cut(v, []byte("=")); string(name) {
		case "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS":
			options = append(append(options, ' '), value...)
		}
	}
	for _, m := range storeOption.FindAllSubmatch(options, -1) {
		names = append(names, string(m[1]))
	}
	if len(names) > 0 {
		return names
	}
	// The list is in lib/security, and the library in lib/server or, for Java 8,
	// in lib/amd64/server.
	root := filepath.Join(dir, "root")
	lib := path.Dir(path.Dir(library))
	for range 2 {
		for _, name := range []string{"jssecacerts", "cacerts"} { // the first one that exists counts
			if f, err := openIn(root, path.Join(lib, "security", name), unix.O_PATH); err == nil {
				f.Close()
				return []string{path.Join(lib, "security", name)}
			}
		}
		lib = path.Dir(lib)
	}
	return nil
}

// maxStore is the largest list of certificates that is read. Real ones have
// less than 1 MB.
const maxStore = 16 << 20

// contains reports whether a file has some data. The file's name comes from
// the job, so it can be anything.
func contains(root, name string, data []byte) bool {
	if !path.IsAbs(name) {
		return false
	}
	f, err := openIn(root, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
	if err != nil {
		return false
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return false
	}
	all, err := io.ReadAll(io.LimitReader(f, maxStore))
	return err == nil && bytes.Contains(all, data)
}

// openIn opens a file by its name in a container or another program's file
// system. Links can't lead out of it.
func openIn(root, name string, flags uint64) (*os.File, error) {
	dir, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat2(dir, strings.TrimPrefix(name, "/"), &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}
