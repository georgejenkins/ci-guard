package netfilter

import (
	"encoding/binary"
	"errors"
	"slices"
	"time"

	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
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

func (b *batch) newTable(flags uint32) {
	b.add(unix.NFT_MSG_NEWTABLE, func(ae *netlink.AttributeEncoder) error {
		ae.String(unix.NFTA_TABLE_NAME, b.table)
		ae.Uint32(unix.NFTA_TABLE_FLAGS, flags)
		return nil
	})
}

func (b *batch) deleteTable() {
	b.add(unix.NFT_MSG_DELTABLE, func(ae *netlink.AttributeEncoder) error {
		ae.String(unix.NFTA_TABLE_NAME, b.table)
		return nil
	})
}

func (b *batch) chain(name, kind string, hook uint32, priority int32, policy uint32) {
	b.add(unix.NFT_MSG_NEWCHAIN, func(ae *netlink.AttributeEncoder) error {
		ae.String(unix.NFTA_CHAIN_TABLE, b.table)
		ae.String(unix.NFTA_CHAIN_NAME, name)
		ae.String(unix.NFTA_CHAIN_TYPE, kind)
		ae.Uint32(unix.NFTA_CHAIN_POLICY, policy)
		ae.Nested(unix.NFTA_CHAIN_HOOK, func(ae *netlink.AttributeEncoder) error {
			ae.Uint32(unix.NFTA_HOOK_HOOKNUM, hook)
			ae.Int32(unix.NFTA_HOOK_PRIORITY, priority)
			return nil
		})
		return nil
	})
}

func (b *batch) rule(chain string, parts ...[]expr.Any) {
	b.add(unix.NFT_MSG_NEWRULE, func(ae *netlink.AttributeEncoder) error {
		ae.String(unix.NFTA_RULE_TABLE, b.table)
		ae.String(unix.NFTA_RULE_CHAIN, chain)
		ae.Nested(unix.NFTA_RULE_EXPRESSIONS, func(ae *netlink.AttributeEncoder) error {
			for _, e := range slices.Concat(parts...) {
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
