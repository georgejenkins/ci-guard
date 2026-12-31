package lockdown

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

// validate has to warn about lists of programs with these folders.
func TestToolFoldersInPolicies(t *testing.T) {
	for _, folder := range ToolFolders() {
		_, problems := policy.Parse([]byte("version: 1\nmode: enforce\nprograms: {allow: ["+folder+"/x]}\n"), policy.Local)
		if len(problems) != 1 || !strings.Contains(problems[0].String(), "is in "+folder+", where steps") {
			t.Errorf("%s: got %v", folder, problems)
		}
	}
}

func TestParseMounts(t *testing.T) {
	got := parseMounts([]byte(`25 30 0:23 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
30 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw,discard
94 30 7:1 / /snap/core20/1 ro,nodev,relatime shared:40 - squashfs /dev/loop1 ro
95 30 0:50 / /mnt/a\040b\134c rw - tmpfs none rw

broken line
`))
	want := []mount{
		{"/sys", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC | unix.MS_RELATIME},
		{"/", unix.MS_RELATIME},
		{"/snap/core20/1", unix.MS_RDONLY | unix.MS_NODEV | unix.MS_RELATIME},
		{`/mnt/a b\c`, 0},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestUserOf(t *testing.T) {
	proc := t.TempDir()
	write := func(pid, status string) {
		if err := os.MkdirAll(filepath.Join(proc, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(proc, pid, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("1", "Name:\tnobody\nUid:\t65534\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\nGroups:\t4 65534 \n")
	u, err := UserOf(proc, 1)
	if err != nil || u.UID != 65534 || u.GID != 65534 || !slices.Equal(u.Groups, []uint32{4, 65534}) || u.Home == "" {
		t.Errorf("got %+v, %v", u, err)
	}
	// A saved ID of root's is as good as being root.
	write("2", "Uid:\t65534\t65534\t0\t65534\nGid:\t65534\t65534\t65534\t65534\n")
	if u, err := UserOf(proc, 2); err != nil || u.UID != 0 {
		t.Errorf("saved ID: got %+v, %v", u, err)
	}
	write("3", "Uid:\t4000000000\t4000000000\t4000000000\t4000000000\nGid:\t1\t1\t1\t1\n")
	write("4", "Name:\tx\n")
	for _, pid := range []int{3, 4, 5} {
		if u, err := UserOf(proc, pid); err == nil {
			t.Errorf("process %d: got %+v", pid, u)
		}
	}
}

func TestCheckGroups(t *testing.T) {
	if err := checkGroups(User{UID: 1000, GID: 1000, Groups: []uint32{1000, 12345678}}); err != nil {
		t.Error(err)
	}
	if err := checkGroups(User{UID: 1000, GID: 0}); err == nil || !strings.Contains(err.Error(), "root") {
		t.Errorf("group root: %v", err)
	}
}

// TestProbe checks that the probe notices a way to become root. This process
// is root in the tests that can run it.
func TestProbe(t *testing.T) {
	if os.Getenv("CI_GUARD_PROBE") == "1" {
		if err := Probe(os.Stdin); err != nil {
			os.Stdout.WriteString(err.Error())
			os.Exit(1)
		}
		os.Exit(0)
	}
	if os.Geteuid() != 0 {
		if err := Probe(strings.NewReader("")); err != nil {
			t.Skip("this machine is open: ", err)
		}
		return
	}
	if err := Probe(strings.NewReader("")); err == nil {
		t.Error("root wasn't noticed")
	}
	// A program of root's that another user can replace, below a closed folder
	// and not.
	dir, err := os.MkdirTemp("/tmp", "probe")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	open := filepath.Join(dir, "open")
	for _, err := range []error{os.Chmod(dir, 0o755), os.Mkdir(open, 0o755), os.Chmod(open, 0o777), os.WriteFile(filepath.Join(open, "service"), nil, 0o755)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "test")
	if err := os.WriteFile(bin, self, 0o755); err != nil {
		t.Fatal(err)
	}
	// Not 65534, which is what files of others belong to in a user namespace.
	cmd := exec.Command("setpriv", "--reuid=54321", "--regid=54321", "--clear-groups", bin, "-test.run=^TestProbe$")
	cmd.Env = []string{"CI_GUARD_PROBE=1", "PATH=/usr/bin:/bin"}
	cmd.Stdin = strings.NewReader(filepath.Join(open, "service") + "\n" + bin + "\n/not/here\n")
	out, err := cmd.CombinedOutput()
	if want := "it can write to " + open + ", so it can replace " + open + "/service, which root is running"; err == nil || !strings.Contains(string(out), want) {
		t.Errorf("%v: %s", err, out)
	}
	if n := strings.Count(string(out), "root is running"); n != 1 {
		t.Errorf("%d false alarms: %s", n-1, out)
	}
}
