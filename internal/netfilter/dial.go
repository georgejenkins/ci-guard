package netfilter

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Mark is set on ci-guard's own connections, so that the rules let them pass.
// Only root can set one.
const Mark = 0x63696764

// Dialer connects without going through the resolver or the proxy. replace
// chooses another DNS server, if it isn't nil.
func Dialer(replace func(netip.AddrPort) netip.AddrPort) *net.Dialer {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: SetMark}
	d.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if server, err := netip.ParseAddrPort(address); err == nil && replace != nil {
			address = replace(server).String()
		}
		return DialDNS(ctx, 5*time.Second, network, address)
	}}
	return d
}

// DialDNS connects to a DNS server without going through the resolver.
//
// The kernel remembers for up to two minutes that a UDP port's queries weren't
// redirected. A program that got the same port next would bypass the resolver,
// so this uses ports that programs aren't given.
func DialDNS(ctx context.Context, timeout time.Duration, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout, Control: SetMark}
	if first, count := ownPorts(); strings.HasPrefix(network, "udp") && count > 0 {
		for range 20 {
			d.LocalAddr = &net.UDPAddr{Port: first + rand.IntN(count)}
			conn, err := d.DialContext(ctx, network, address)
			if !errors.Is(err, unix.EADDRINUSE) {
				return conn, err
			}
		}
		d.LocalAddr = nil
	}
	return d.DialContext(ctx, network, address)
}

// ownPorts returns a range of ports that the kernel doesn't give to programs.
// It avoids low ports, because services use many of them.
var ownPorts = sync.OnceValues(func() (first, count int) {
	const lowest, enough = 20000, 1000
	var low, high int
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return 0, 0
	}
	if _, err := fmt.Sscan(string(data), &low, &high); err != nil {
		return 0, 0
	}
	first, count = lowest, low-lowest
	if above := 65535 - high; above > count {
		first, count = high+1, above
	}
	if count < enough {
		return 0, 0
	}
	return first, count
})

// SetMark is for net.Dialer.Control. It keeps a connection out of the rules.
func SetMark(_, _ string, c syscall.RawConn) error {
	var err error
	ctlErr := c.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, Mark)
	})
	return errors.Join(ctlErr, err)
}
