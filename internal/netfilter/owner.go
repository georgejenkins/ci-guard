package netfilter

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// ErrNoOwner means that no program outside a container has a connection.
var ErrNoOwner = errors.New("no program on this VM has the connection")

// From linux/sock_diag.h and linux/inet_diag.h.
const (
	sockDiagByFamily = 20
	inetDiagMessage  = 72 // the size of inet_diag_msg
	inetDiagCgroup   = 21 // INET_DIAG_CGROUP_ID
)

// Owner returns the control group of the program that opened a TCP connection.
// The program sees itself as client, and the other side as server. That of a
// container isn't found, unless the container has the VM's own network.
func Owner(client, server netip.AddrPort) (cgroup uint64, err error) {
	conn, err := netlink.Dial(unix.NETLINK_SOCK_DIAG, nil)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	family := byte(unix.AF_INET)
	if client.Addr().Is6() {
		family = unix.AF_INET6
	}
	req := make([]byte, 56)
	req[0], req[1] = family, unix.IPPROTO_TCP
	binary.NativeEndian.PutUint32(req[4:], ^uint32(0)) // in any state
	binary.BigEndian.PutUint16(req[8:], client.Port())
	binary.BigEndian.PutUint16(req[10:], server.Port())
	copy(req[12:28], client.Addr().AsSlice())
	copy(req[28:44], server.Addr().AsSlice())
	binary.NativeEndian.PutUint64(req[48:], ^uint64(0)) // INET_DIAG_NOCOOKIE
	answers, err := conn.Execute(netlink.Message{Header: netlink.Header{Type: sockDiagByFamily, Flags: netlink.Request}, Data: req})
	if errors.Is(err, unix.ENOENT) {
		return 0, ErrNoOwner
	} else if err != nil {
		return 0, err
	}
	for _, a := range answers {
		if len(a.Data) < inetDiagMessage {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(a.Data[inetDiagMessage:])
		if err != nil {
			return 0, err
		}
		for ad.Next() {
			if ad.Type() == inetDiagCgroup {
				cgroup = ad.Uint64()
			}
		}
		if err := ad.Err(); err != nil {
			return 0, err
		}
	}
	if cgroup == 0 {
		return 0, errors.New("the kernel doesn't say which control group has the connection")
	}
	return cgroup, nil
}
