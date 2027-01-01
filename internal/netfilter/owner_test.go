package netfilter

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestOwner(t *testing.T) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skip(err)
	}
	var want uint64
	for line := range strings.Lines(string(data)) {
		if path, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			for _, root := range []string{"/sys/fs/cgroup", "/sys/fs/cgroup/unified"} {
				if info, err := os.Stat(root + path); err == nil && want == 0 {
					want = info.Sys().(*syscall.Stat_t).Ino
				}
			}
		}
	}
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := net.Listen("tcp", address)
		if err != nil {
			t.Log(err)
			continue
		}
		defer l.Close()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		client, server := c.LocalAddr().(*net.TCPAddr).AddrPort(), c.RemoteAddr().(*net.TCPAddr).AddrPort()
		got, err := Owner(client, server)
		if err != nil || (want != 0 && got != want) {
			t.Errorf("%s: got %d, %v, want %d", address, got, err, want)
		}
		if _, err := Owner(netip.AddrPortFrom(client.Addr(), 1), server); !errors.Is(err, ErrNoOwner) {
			t.Errorf("%s: a connection that doesn't exist: %v", address, err)
		}
	}
}
