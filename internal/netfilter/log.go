package netfilter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	logGroup = 25449 // any number that nothing else uses
	logBytes = 128   // enough for the headers
)

// From linux/netfilter/nfnetlink_log.h.
const (
	nfulMsgPacket = unix.NFNL_SUBSYS_ULOG<<8 | 0
	nfulMsgConfig = unix.NFNL_SUBSYS_ULOG<<8 | 1

	nfulaPayload = 9
	nfulaUID     = 11

	nfulaCfgCmd       = 1
	nfulaCfgMode      = 2
	nfulaCfgThreshold = 5

	nfulnlCfgCmdBind = 1
	nfulnlCopyPacket = 2

	unknownUser = -1
)

// Packet is one that the rules refused.
type Packet struct {
	Protocol string // tcp, udp, icmp or the protocol's number
	Client   netip.AddrPort
	Server   netip.AddrPort
	UID      int // the user of the program that sent it, or -1
}

// Log reads refused packets.
type Log struct{ conn *netlink.Conn }

// OpenLog begins to read refused packets.
func OpenLog() (*Log, error) {
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, err
	}
	conn.SetReadBuffer(1 << 20)
	// Losing entries is better than an error that ends the log.
	conn.SetOption(netlink.NoENOBUFS, true)
	configure := func(kind uint16, data []byte) error {
		attrs, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: kind, Data: data}})
		if err != nil {
			return err
		}
		_, err = conn.Execute(netlink.Message{
			Header: netlink.Header{Type: nfulMsgConfig, Flags: netlink.Request | netlink.Acknowledge},
			Data:   append(binary.BigEndian.AppendUint16([]byte{unix.AF_UNSPEC, unix.NFNETLINK_V0}, logGroup), attrs...),
		})
		return err
	}
	mode := append(binary.BigEndian.AppendUint32(nil, logBytes), nfulnlCopyPacket, 0)
	// The kernel would otherwise hold entries back for up to a second.
	atOnce := binary.BigEndian.AppendUint32(nil, 1)
	if err := errors.Join(configure(nfulaCfgCmd, []byte{nfulnlCfgCmdBind}), configure(nfulaCfgMode, mode), configure(nfulaCfgThreshold, atOnce)); err != nil {
		conn.Close()
		return nil, err
	}
	return &Log{conn}, nil
}

// Close ends the log.
func (l *Log) Close() error { return l.conn.Close() }

// Read waits for packets. It skips any that it can't read.
func (l *Log) Read() ([]Packet, error) {
	messages, err := l.conn.Receive()
	if err != nil {
		return nil, err
	}
	var out []Packet
	for _, m := range messages {
		if m.Header.Type != nfulMsgPacket || len(m.Data) < 4 {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[4:])
		if err != nil {
			continue
		}
		p, ok := Packet{UID: unknownUser}, false
		uid := unknownUser
		for ad.Next() {
			switch b := ad.Bytes(); {
			case ad.Type() == nfulaPayload:
				p, ok = readPacket(b)
			case ad.Type() == nfulaUID && len(b) == 4:
				uid = int(binary.BigEndian.Uint32(b))
			}
		}
		if ok {
			p.UID = uid
			out = append(out, p)
		}
	}
	return out, nil
}

// readPacket reads the start of an IP packet.
func readPacket(b []byte) (p Packet, ok bool) {
	var src, dst netip.Addr
	var number byte
	switch {
	case len(b) >= 20 && b[0]>>4 == 4:
		src, dst, number = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20])), b[9]
		size := int(b[0]&15) * 4
		if size < 20 || len(b) < size {
			return p, false
		}
		b = b[size:]
	case len(b) >= 40 && b[0]>>4 == 6:
		src, dst, number = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40])), b[6]
		b = b[40:]
	default:
		return p, false
	}
	var from, to uint16
	p.Protocol = protocolName(number)
	if hasPorts := number == unix.IPPROTO_TCP || number == unix.IPPROTO_UDP || number == unix.IPPROTO_UDPLITE || number == unix.IPPROTO_SCTP; hasPorts && len(b) >= 4 {
		from, to = binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
	}
	p.Client, p.Server = netip.AddrPortFrom(src, from), netip.AddrPortFrom(dst, to)
	return p, true
}

func protocolName(number byte) string {
	switch number {
	case unix.IPPROTO_TCP:
		return "tcp"
	case unix.IPPROTO_UDP:
		return "udp"
	case unix.IPPROTO_ICMP, unix.IPPROTO_ICMPV6:
		return "icmp"
	}
	return fmt.Sprintf("protocol %d", number)
}
