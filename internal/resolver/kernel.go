package resolver

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// udpSocket keeps the local address of each packet, which the kernel needs to
// match an answer with its query.
type udpSocket struct {
	conn *net.UDPConn
	v6   bool
}

func listenUDP(family string, port uint16) (*udpSocket, error) {
	conn, err := net.ListenUDP("udp"+family, &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, err
	}
	s := &udpSocket{conn, family == "6"}
	raw, err := conn.SyscallConn()
	if err != nil {
		conn.Close()
		return nil, err
	}
	ctlErr := raw.Control(func(fd uintptr) {
		if s.v6 {
			err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		} else {
			err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
		}
	})
	if err := errors.Join(ctlErr, err); err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetReadBuffer(4 << 20)
	return s, nil
}

func (s *udpSocket) read(buf []byte) (n int, client, local netip.AddrPort, err error) {
	oob := make([]byte, 128)
	n, oobn, _, from, err := s.conn.ReadMsgUDPAddrPort(buf, oob)
	if err != nil {
		return 0, client, local, err
	}
	client = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return 0, client, local, err
	}
	port := uint16(s.conn.LocalAddr().(*net.UDPAddr).Port)
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= 12:
			// struct in_pktinfo: interface, local address, destination address
			local = netip.AddrPortFrom(netip.AddrFrom4([4]byte(m.Data[8:12])), port)
		case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= 16:
			local = netip.AddrPortFrom(netip.AddrFrom16([16]byte(m.Data[:16])), port)
		}
	}
	if !local.IsValid() {
		return 0, client, local, errors.New("no local address")
	}
	return n, client, local, nil
}

func (s *udpSocket) write(msg []byte, client, local netip.AddrPort) error {
	var oob []byte
	if s.v6 {
		oob = unix.PktInfo6(&unix.Inet6Pktinfo{Addr: local.Addr().As16()})
	} else {
		oob = unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: local.Addr().As4()})
	}
	_, _, err := s.conn.WriteMsgUDPAddrPort(msg, oob, client)
	return err
}

// tracker asks the kernel where a redirected packet was going.
//
// It has its own socket code because the kernel marks its one answer as part
// of a series and never ends the series, so the netlink package waits forever.
type tracker struct {
	mu  sync.Mutex
	fd  int
	seq uint32
}

func newTracker() (*tracker, error) {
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
	return &tracker{fd: fd}, nil
}

func (t *tracker) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	unix.Close(t.fd)
	t.fd = -1
}

const netlinkHeader = 16

// get sends one request and returns the body of its answer.
func (t *tracker) get(body []byte) ([]byte, error) {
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

// original returns both ends of a connection as the client sees them. client
// and local are its ends as seen here, after the redirect.
func (t *tracker) original(protocol string, client, local netip.AddrPort) (source, server netip.AddrPort, err error) {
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

const tableName = "ci-guard-dns"

// redirect sends every query to port 53 to a local port instead. Closing the
// result removes the rules. So does the end of this process, because the
// kernel deletes a table with an owner when the owner's socket closes.
//
// The nftables package can't set the owner flag, so this sends the messages
// itself.
func redirect(port uint16, v6 bool) (io.Closer, error) {
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, err
	}
	family := byte(unix.NFPROTO_IPV4)
	if v6 {
		family = unix.NFPROTO_INET
	}
	b := &batch{family: family, table: tableName}
	b.newTable()
	b.chain("output", unix.NF_INET_LOCAL_OUT)
	b.chain("prerouting", unix.NF_INET_PRE_ROUTING)
	b.rule("output",
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(mark)},
		&expr.Verdict{Kind: expr.VerdictReturn},
	)
	// Packets on the loopback interface have already been through "output".
	lo := make([]byte, unix.IFNAMSIZ)
	copy(lo, "lo")
	b.rule("prerouting",
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: lo},
		&expr.Verdict{Kind: expr.VerdictReturn},
	)
	for _, chain := range []string{"output", "prerouting"} {
		for _, protocol := range []byte{unix.IPPROTO_UDP, unix.IPPROTO_TCP} {
			b.rule(chain,
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protocol}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(53)},
				&expr.Immediate{Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
				&expr.Redir{RegisterProtoMin: 1},
			)
		}
	}
	if err := b.send(conn); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

const (
	tableOwner = 2 // NFT_TABLE_F_OWNER

	// natPriority runs before Docker's own rules, which use -100.
	natPriority = -110
)

// batch is a set of firewall changes that the kernel makes together.
type batch struct {
	family   byte
	table    string
	messages []netlink.Message
	err      error
}

func (b *batch) add(kind uint16, attrs func(*netlink.AttributeEncoder) error) {
	ae := netlink.NewAttributeEncoder()
	ae.ByteOrder = binary.BigEndian
	err := attrs(ae)
	data, encodeErr := ae.Encode()
	b.err = errors.Join(b.err, err, encodeErr)
	b.messages = append(b.messages, netlink.Message{
		Header: netlink.Header{Type: netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | kind), Flags: netlink.Request | netlink.Create | netlink.Append},
		Data:   append([]byte{b.family, unix.NFNETLINK_V0, 0, 0}, data...),
	})
}

// newTable adds a table that the kernel deletes when the socket closes.
func (b *batch) newTable() {
	b.add(unix.NFT_MSG_NEWTABLE, func(ae *netlink.AttributeEncoder) error {
		ae.String(unix.NFTA_TABLE_NAME, b.table)
		ae.Uint32(unix.NFTA_TABLE_FLAGS, tableOwner)
		return nil
	})
}

func (b *batch) chain(name string, hook uint32) {
	b.add(unix.NFT_MSG_NEWCHAIN, func(ae *netlink.AttributeEncoder) error {
		ae.String(unix.NFTA_CHAIN_TABLE, b.table)
		ae.String(unix.NFTA_CHAIN_NAME, name)
		ae.String(unix.NFTA_CHAIN_TYPE, "nat")
		ae.Nested(unix.NFTA_CHAIN_HOOK, func(ae *netlink.AttributeEncoder) error {
			ae.Uint32(unix.NFTA_HOOK_HOOKNUM, hook)
			ae.Int32(unix.NFTA_HOOK_PRIORITY, natPriority)
			return nil
		})
		return nil
	})
}

func (b *batch) rule(chain string, exprs ...expr.Any) {
	b.add(unix.NFT_MSG_NEWRULE, func(ae *netlink.AttributeEncoder) error {
		ae.String(unix.NFTA_RULE_TABLE, b.table)
		ae.String(unix.NFTA_RULE_CHAIN, chain)
		ae.Nested(unix.NFTA_RULE_EXPRESSIONS, func(ae *netlink.AttributeEncoder) error {
			for _, e := range exprs {
				data, err := expr.Marshal(b.family, e)
				if err != nil {
					return err
				}
				ae.Bytes(unix.NLA_F_NESTED|unix.NFTA_LIST_ELEM, data)
			}
			return nil
		})
		return nil
	})
}

func (b *batch) send(conn *netlink.Conn) error {
	if b.err != nil {
		return b.err
	}
	// The kernel reports every error, but success only when asked.
	b.messages[len(b.messages)-1].Header.Flags |= netlink.Acknowledge
	edge := func(kind netlink.HeaderType) netlink.Message {
		return netlink.Message{
			Header: netlink.Header{Type: kind, Flags: netlink.Request},
			Data:   []byte{0, unix.NFNETLINK_V0, 0, unix.NFNL_SUBSYS_NFTABLES},
		}
	}
	all := append([]netlink.Message{edge(unix.NFNL_MSG_BATCH_BEGIN)}, b.messages...)
	if _, err := conn.SendMessages(append(all, edge(unix.NFNL_MSG_BATCH_END))); err != nil {
		return err
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Receive()
	return err
}
