package netfilter

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Tracker asks the kernel where a redirected packet was going.
//
// It has its own socket code because the kernel marks its one answer as part
// of a series and never ends the series, so the netlink package waits forever.
type Tracker struct {
	mu  sync.Mutex
	fd  int
	seq uint32
}

// NewTracker opens the kernel's connection table.
func NewTracker() (*Tracker, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
	if err == nil {
		err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &Tracker{fd: fd}, nil
}

// Close ends its use.
func (t *Tracker) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	unix.Close(t.fd)
	t.fd = -1
}

const netlinkHeader = 16

// get sends one request and returns the body of its answer.
func (t *Tracker) get(body []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq++
	msg := make([]byte, netlinkHeader, netlinkHeader+len(body))
	binary.NativeEndian.PutUint32(msg, uint32(netlinkHeader+len(body)))
	binary.NativeEndian.PutUint16(msg[4:], conntrackGet)
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(msg[8:], t.seq)
	if err := unix.Sendto(t.fd, append(msg, body...), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	buf := make([]byte, 8<<10)
	for {
		n, _, err := unix.Recvfrom(t.fd, buf, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		} else if err != nil {
			return nil, err
		}
		if n < netlinkHeader || binary.NativeEndian.Uint32(buf[8:]) != t.seq {
			continue // the answer to a request that timed out
		}
		size := int(binary.NativeEndian.Uint32(buf))
		if size < netlinkHeader+4 || size > n {
			return nil, errors.New("unexpected answer from the kernel")
		}
		answer := buf[netlinkHeader:size]
		if binary.NativeEndian.Uint16(buf[4:]) == unix.NLMSG_ERROR {
			return nil, unix.Errno(-int32(binary.NativeEndian.Uint32(answer)))
		}
		return answer, nil
	}
}

// From linux/netfilter/nfnetlink_conntrack.h.
const (
	conntrackGet    = unix.NFNL_SUBSYS_CTNETLINK<<8 | 1
	conntrackDelete = unix.NFNL_SUBSYS_CTNETLINK<<8 | 2

	ctaTupleOrig  = 1
	ctaTupleReply = 2
	ctaZone       = 18

	ctaTupleIP    = 1
	ctaTupleProto = 2

	ctaIPv4Src = 1
	ctaIPv4Dst = 2
	ctaIPv6Src = 3
	ctaIPv6Dst = 4

	ctaProtoNum     = 1
	ctaProtoSrcPort = 2
	ctaProtoDstPort = 3
)

// Original returns both ends of a connection as the client sees them. client
// and local are its ends as seen here, after the redirect.
func (t *Tracker) Original(protocol string, client, local netip.AddrPort) (source, server netip.AddrPort, err error) {
	num := uint8(unix.IPPROTO_UDP)
	if protocol == "tcp" {
		num = unix.IPPROTO_TCP
	}
	family, srcType, dstType := byte(unix.AF_INET), uint16(ctaIPv4Src), uint16(ctaIPv4Dst)
	if client.Addr().Is6() {
		family, srcType, dstType = unix.AF_INET6, ctaIPv6Src, ctaIPv6Dst
	}
	ae := netlink.NewAttributeEncoder()
	ae.ByteOrder = binary.BigEndian
	// Look it up by the answer's direction, from here to the client.
	ae.Nested(ctaTupleReply, func(ae *netlink.AttributeEncoder) error {
		ae.Nested(ctaTupleIP, func(ae *netlink.AttributeEncoder) error {
			ae.Bytes(srcType, local.Addr().AsSlice())
			ae.Bytes(dstType, client.Addr().AsSlice())
			return nil
		})
		ae.Nested(ctaTupleProto, func(ae *netlink.AttributeEncoder) error {
			ae.Uint8(ctaProtoNum, num)
			ae.Uint16(ctaProtoSrcPort, local.Port())
			ae.Uint16(ctaProtoDstPort, client.Port())
			return nil
		})
		return nil
	})
	attrs, err := ae.Encode()
	if err != nil {
		return source, server, err
	}
	answer, err := t.get(append([]byte{family, unix.NFNETLINK_V0, 0, 0}, attrs...))
	if err != nil {
		return source, server, err
	}
	ad, err := netlink.NewAttributeDecoder(answer[4:])
	if err != nil {
		return source, server, err
	}
	for ad.Next() {
		if ad.Type() == ctaTupleOrig {
			ad.Nested(func(ad *netlink.AttributeDecoder) error {
				source, server, err = readTuple(ad, srcType, dstType)
				return err
			})
		}
	}
	if err := ad.Err(); err != nil {
		return source, server, err
	}
	if !source.IsValid() || !server.IsValid() {
		return source, server, errors.New("the kernel's answer has no addresses")
	}
	return source, server, nil
}

func readTuple(ad *netlink.AttributeDecoder, srcType, dstType uint16) (src, dst netip.AddrPort, err error) {
	var srcAddr, dstAddr netip.Addr
	var srcPort, dstPort uint16
	for ad.Next() {
		switch ad.Type() {
		case ctaTupleIP:
			ad.Nested(func(ad *netlink.AttributeDecoder) error {
				for ad.Next() {
					switch ad.Type() {
					case srcType:
						srcAddr, _ = netip.AddrFromSlice(ad.Bytes())
					case dstType:
						dstAddr, _ = netip.AddrFromSlice(ad.Bytes())
					}
				}
				return nil
			})
		case ctaTupleProto:
			ad.Nested(func(ad *netlink.AttributeDecoder) error {
				for ad.Next() {
					if b := ad.Bytes(); len(b) == 2 {
						switch ad.Type() {
						case ctaProtoSrcPort:
							srcPort = binary.BigEndian.Uint16(b)
						case ctaProtoDstPort:
							dstPort = binary.BigEndian.Uint16(b)
						}
					}
				}
				return nil
			})
		}
	}
	return netip.AddrPortFrom(srcAddr, srcPort), netip.AddrPortFrom(dstAddr, dstPort), ad.Err()
}

// Forget makes the kernel decide again where UDP queries go. It otherwise
// remembers for up to two minutes, for each port. After the redirect ends, a
// program with a remembered port would get no answer.
func Forget() error {
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	entries, err := conn.Execute(netlink.Message{
		Header: netlink.Header{Type: conntrackGet, Flags: netlink.Request | netlink.Dump},
		Data:   []byte{unix.AF_UNSPEC, unix.NFNETLINK_V0, 0, 0},
	})
	if err != nil {
		return err
	}
	for _, e := range entries {
		if len(e.Data) < 4 {
			continue
		}
		id, ok := udpQuery(e.Data[4:])
		if !ok {
			continue
		}
		_, err := conn.Execute(netlink.Message{
			Header: netlink.Header{Type: conntrackDelete, Flags: netlink.Request | netlink.Acknowledge},
			Data:   append([]byte{e.Data[0], unix.NFNETLINK_V0, 0, 0}, id...),
		})
		if err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	return nil
}

// udpQuery reports whether an entry is for UDP to port 53, and returns the
// attributes that identify it.
func udpQuery(entry []byte) (id []byte, ok bool) {
	ad, err := netlink.NewAttributeDecoder(entry)
	if err != nil {
		return nil, false
	}
	ae := netlink.NewAttributeEncoder()
	for ad.Next() {
		switch ad.Type() {
		case ctaTupleOrig:
			ae.Bytes(unix.NLA_F_NESTED|ctaTupleOrig, ad.Bytes())
			ad.Nested(func(ad *netlink.AttributeDecoder) error {
				protocol, port := readProto(ad)
				ok = protocol == unix.IPPROTO_UDP && port == 53
				return nil
			})
		case ctaZone:
			ae.Bytes(ctaZone, ad.Bytes())
		}
	}
	id, err = ae.Encode()
	return id, ok && err == nil && ad.Err() == nil
}

func readProto(ad *netlink.AttributeDecoder) (protocol uint8, dstPort uint16) {
	for ad.Next() {
		if ad.Type() != ctaTupleProto {
			continue
		}
		ad.Nested(func(ad *netlink.AttributeDecoder) error {
			for ad.Next() {
				switch b := ad.Bytes(); {
				case ad.Type() == ctaProtoNum && len(b) == 1:
					protocol = b[0]
				case ad.Type() == ctaProtoDstPort && len(b) == 2:
					dstPort = binary.BigEndian.Uint16(b)
				}
			}
			return nil
		})
	}
	return protocol, dstPort
}
