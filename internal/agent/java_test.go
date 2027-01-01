package agent

import (
	"encoding/pem"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// This program connects and then waits.
const javaProgram = `public class P { public static void main(String[] a) throws Exception {
	var s = new java.net.Socket("127.0.0.1", Integer.parseInt(a[0]));
	System.in.read(); } }`

func TestJavaTrust(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("this test needs Java 11 or later")
	}
	dir := t.TempDir()
	write := func(name, text string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(dir, name)
	}
	program := write("P.java", javaProgram)
	const cert = "the certificate"
	with, without := write("with", "a list with "+cert+" in it"), write("without", "another list")
	pipe := filepath.Join(dir, "pipe") // nobody writes to it
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())

	// connect starts a program that connects, and returns whether it trusts
	// the certificate.
	connect := func(t *testing.T, certificate []byte, env string, args ...string) bool {
		t.Helper()
		cmd := exec.Command(args[0], args[1:]...)
		for _, v := range os.Environ() {
			if !strings.Contains(v, "JAVA") {
				cmd.Env = append(cmd.Env, v)
			}
		}
		cmd.Env = append(cmd.Env, env)
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer cmd.Wait()
		defer in.Close()
		conn, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		write("cgroup.procs", "1\n"+strconv.Itoa(cmd.Process.Pid)+"\n")
		j := &javaTrust{proc: "/proc", steps: os.Getpid(), group: dir, certificate: certificate}
		client, server := conn.RemoteAddr().(*net.TCPAddr).AddrPort(), conn.LocalAddr().(*net.TCPAddr).AddrPort()
		if j.trusts(server, client) || j.trusts(client, netip.AddrPortFrom(server.Addr(), 1)) {
			t.Error("another connection is trusted")
		}
		return j.trusts(client, server)
	}
	const option = "-Djavax.net.ssl.trustStore="
	for name, test := range map[string]struct {
		env  string
		args []string
		want bool
	}{
		"its own list":          {"X=" + option + with, nil, false},
		"another list":          {"", []string{option + with}, true},
		"one without it":        {"", []string{option + without}, false},
		"no regular file":       {"", []string{option + pipe}, false},
		"a relative path":       {"", []string{option + "with"}, false},
		"set in a variable":     {"JAVA_TOOL_OPTIONS=-Xshare:auto " + option + with, nil, true},
		"another in a variable": {"JDK_JAVA_OPTIONS=" + option + without, []string{option + with}, false},
		"two lists":             {"", []string{option + without, option + with}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := connect(t, []byte(cert), test.env, append(append([]string{java}, test.args...), program, port)...); got != test.want {
				t.Errorf("got %v", got)
			}
		})
	}
	t.Run("the system's list", func(t *testing.T) {
		bundle, err := os.ReadFile(bundleFile)
		block, _ := pem.Decode(bundle)
		real, _ := filepath.EvalSymlinks(java)
		store, _ := filepath.EvalSymlinks(filepath.Join(filepath.Dir(real), "../lib/security/cacerts"))
		if err != nil || block == nil || !strings.HasPrefix(store, "/etc/ssl/certs/") {
			t.Skip("this Java doesn't follow the system's list")
		}
		if !connect(t, block.Bytes, "", java, program, port) {
			t.Error("got false")
		}
	})
	t.Run("another program", func(t *testing.T) {
		if connect(t, []byte(cert), "JAVA_TOOL_OPTIONS="+option+with, "bash", "-c", `exec 3<>"/dev/tcp/127.0.0.1/$0"; read`, port) {
			t.Error("got true")
		}
	})
}

func TestProcAddress(t *testing.T) {
	for _, test := range []struct {
		address string
		six     bool
		want    string
	}{
		{"127.0.0.1:443", false, "0100007F:01BB"},
		{"127.0.0.1:443", true, "0000000000000000FFFF00000100007F:01BB"},
		{"[::ffff:10.1.2.3]:80", false, "0302010A:0050"},
		{"[2001:db8::1]:65535", true, "B80D0120000000000000000001000000:FFFF"},
		{"[2001:db8::1]:65535", false, ""},
	} {
		if got := procAddress(netip.MustParseAddrPort(test.address), test.six); got != test.want {
			t.Errorf("%s: got %q, want %q", test.address, got, test.want)
		}
	}
}
