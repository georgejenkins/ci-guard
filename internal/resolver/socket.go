package resolver

import (
	"errors"
	"net"
	"net/netip"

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
