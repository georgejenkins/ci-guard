// Package netfilter controls the VM's network with the kernel's firewall.
package netfilter

import (
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Rules say what happens to the VM's traffic, and that of its containers.
type Rules struct {
	// DNS is the local port that gets every query to port 53.
	DNS uint16
	// Proxy is the local port that gets every connection to ports 80 and 443,
	// or 0 to leave them alone.
	Proxy uint16
	// Interface connects to containers that may use the network in enforce
	// mode, or is empty if there are none. In monitor mode all of them may.
	Interface string
	// Containers lets Docker's containers use the network in enforce mode, with
	// the same limits as other programs. They can also reach each other and
	// this VM.
	Containers bool
	// Enforce drops everything else that would leave the VM. The rules then
	// stay when this process ends, so the VM has no network until it is back.
	// Otherwise the kernel removes them, and the VM works as if they had never
	// been there.
	Enforce bool

	uplinks []string // the devices that lead out of the VM
}

const (
	tableName = "ci-guard"

	tableOwner   = 2 // NFT_TABLE_F_OWNER: only this process can change the table
	tablePersist = 4 // NFT_TABLE_F_PERSIST: it stays when this process ends

	// natPriority runs before Docker's own rules, which use -100.
	natPriority    = -110
	filterPriority = 0
	// earlyPriority runs before the kernel matches packets to connections.
	earlyPriority = -300

	accept = 1 // NF_ACCEPT
	drop   = 0 // NF_DROP
)

// Apply replaces the rules in one step. Closing the result has the same effect
// as the end of this process.
//
// The nftables package can't set these table flags, so this sends the messages
// itself.
func Apply(r Rules) (io.Closer, error) {
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, err
	}
	b := &batch{family: unix.NFPROTO_IPV4, table: tableName}
	if fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0); err == nil {
		unix.Close(fd)
		b.family = unix.NFPROTO_INET
	}
	r.uplinks = uplinks("/proc/net/route", "/proc/net/ipv6_route")
	r.write(b)
	if err := b.send(conn); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (r *Rules) write(b *batch) {
	flags := uint32(tableOwner)
	if r.Enforce {
		// An earlier process may have left its table. Adding it again takes it
		// over, so that it can be deleted.
		flags |= tablePersist
		b.newTable(flags)
		b.deleteTable()
	}
	b.newTable(flags)

	b.chain("nat-output", "nat", unix.NF_INET_LOCAL_OUT, natPriority, accept)
	b.chain("nat-prerouting", "nat", unix.NF_INET_PRE_ROUTING, natPriority, accept)
	b.rule("nat-output", own(), verdict(expr.VerdictReturn))
	// Packets on the loopback interface have already been through the output
	// chain.
	b.rule("nat-prerouting", from("lo"), verdict(expr.VerdictReturn))
	// These come before all others, which let some connections through.
	for _, c := range r.sources() {
		b.rule(c.chain, c.match, protocol(unix.IPPROTO_UDP), port(53), redirect(r.DNS))
		b.rule(c.chain, c.match, protocol(unix.IPPROTO_TCP), port(53), redirect(r.DNS))
	}
	for _, c := range r.sources() {
		if r.Proxy == 0 {
			break
		}
		chain, source := c.chain, c.match
		// Programs may talk to services on this VM.
		b.rule(chain, toLocal(), verdict(expr.VerdictReturn))
		if r.Enforce && chain == "nat-output" {
			r.platform(b, chain, expr.VerdictReturn)
			if r.Containers {
				b.rule(chain, intoBridge(), verdict(expr.VerdictReturn))
			}
		}
		if c.private && r.Enforce {
			// Allowed names can have private addresses too.
			for _, device := range r.uplinks {
				b.rule(chain, source, leaves(device), protocol(unix.IPPROTO_TCP), port(80), redirect(r.Proxy))
				b.rule(chain, source, leaves(device), protocol(unix.IPPROTO_TCP), port(443), redirect(r.Proxy))
			}
		}
		if c.private {
			for _, p := range Private {
				b.rule(chain, source, to(b.family, p), verdict(expr.VerdictReturn))
			}
		}
		b.rule(chain, source, protocol(unix.IPPROTO_TCP), port(80), redirect(r.Proxy))
		b.rule(chain, source, protocol(unix.IPPROTO_TCP), port(443), redirect(r.Proxy))
	}
	if r.Enforce {
		r.filter(b)
	}
}

// source is where connections come from that get redirected.
type source struct {
	chain string
	match []expr.Any // nil for everything in the chain
	// private leaves connections to private networks alone.
	private bool
}

func (r *Rules) sources() []source {
	if !r.Enforce {
		// Only names are blocked in monitor mode, and services on private
		// networks, such as containers, rarely have one.
		return []source{{"nat-output", nil, true}, {"nat-prerouting", nil, true}}
	}
	list := []source{{chain: "nat-output"}}
	if r.Interface != "" {
		list = append(list, source{chain: "nat-prerouting", match: from(r.Interface)})
	}
	if r.Containers {
		// Apart from the devices that lead out, private networks are those of
		// other containers.
		list = append(list, source{"nat-prerouting", fromBridge(), true})
	}
	return list
}

// filter closes the VM's network. Whatever the chains above redirected now has
// a local address.
func (r *Rules) filter(b *batch) {
	// A container's root user can send any packet, such as a false answer to
	// the gateway. Its sender must be on the network that it comes from.
	b.chain("sender", "filter", unix.NF_INET_PRE_ROUTING, earlyPriority, accept)
	if r.Interface != "" {
		b.rule("sender", from(r.Interface), elsewhere(), verdict(expr.VerdictDrop))
	}
	if r.Containers {
		b.rule("sender", fromBridge(), elsewhere(), verdict(expr.VerdictDrop))
	}

	b.chain("output", "filter", unix.NF_INET_LOCAL_OUT, filterPriority, drop)
	if r.Containers {
		// A job chooses the addresses of its networks. It could answer the
		// gateway in place of a server that has a private address.
		b.rule("output", own(), intoBridge(), verdict(expr.VerdictDrop))
	}
	b.rule("output", own(), verdict(expr.VerdictAccept))
	b.rule("output", toLocal(), verdict(expr.VerdictAccept))
	b.rule("output", state(expr.CtStateBitESTABLISHED), verdict(expr.VerdictAccept))
	if r.Interface != "" {
		// These are refusals by the rules below.
		b.rule("output", into(r.Interface), state(expr.CtStateBitRELATED), verdict(expr.VerdictAccept))
	}
	if r.Containers {
		b.rule("output", intoBridge(), verdict(expr.VerdictAccept))
	}
	r.platform(b, "output", expr.VerdictAccept)
	addressing(b, "output")
	reject(b, "output")

	b.chain("forward", "filter", unix.NF_INET_FORWARD, filterPriority, drop)
	if r.Containers {
		// Docker's own rules still keep its networks apart.
		b.rule("forward", fromBridge(), intoBridge(), verdict(expr.VerdictAccept))
	}
	reject(b, "forward")

	// An answer to a connection from outside would count as established.
	b.chain("input", "filter", unix.NF_INET_LOCAL_IN, filterPriority, drop)
	b.rule("input", from("lo"), verdict(expr.VerdictAccept))
	b.rule("input", state(expr.CtStateBitESTABLISHED|expr.CtStateBitRELATED), verdict(expr.VerdictAccept))
	if r.Interface != "" {
		b.rule("input", from(r.Interface), redirected(), verdict(expr.VerdictAccept))
		reject(b, "input", from(r.Interface)...)
	}
	if r.Containers {
		b.rule("input", fromBridge(), verdict(expr.VerdictAccept))
	}
	addressing(b, "input")
}

// platform lets root's processes reach the services that the VM's cloud offers
// at fixed addresses. The cloud may stop a VM that doesn't report to them.
// Nothing sent there can reach an attacker.
func (r *Rules) platform(b *batch, chain string, kind expr.VerdictKind) {
	for _, p := range Platform {
		b.rule(chain, root(), to(b.family, p), verdict(kind))
	}
}

// Platform is where clouds offer services to their VMs.
var Platform = prefixes("169.254.0.0/16", "168.63.129.16/32")

// addressing accepts what the VM needs to keep its own addresses. Programs
// can't send any of this without root.
func addressing(b *batch, chain string) {
	dhcp := func(from, to uint16) {
		if chain == "input" {
			from, to = to, from
		}
		b.rule(chain, protocol(unix.IPPROTO_UDP), sourcePort(from), port(to), verdict(expr.VerdictAccept))
	}
	dhcp(68, 67)
	if b.family == unix.NFPROTO_IPV4 {
		return
	}
	dhcp(546, 547)
	// Router and neighbor discovery, and multicast reports.
	for _, kind := range []byte{133, 134, 135, 136, 143} {
		b.rule(chain, protocol(unix.IPPROTO_ICMPV6), []expr.Any{
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
			equal([]byte{kind}),
		}, verdict(expr.VerdictAccept))
	}
}

// reject refuses what is left, or the part of it that match selects, so that
// programs fail at once and don't wait.
func reject(b *batch, chain string, match ...expr.Any) {
	b.rule(chain, match, []expr.Any{
		&expr.Limit{Type: expr.LimitTypePkts, Rate: 200, Unit: expr.LimitTimeSecond, Burst: 1000},
		&expr.Log{Key: 1<<unix.NFTA_LOG_GROUP | 1<<unix.NFTA_LOG_SNAPLEN, Group: logGroup, Snaplen: logBytes},
	})
	b.rule(chain, match, protocol(unix.IPPROTO_TCP), []expr.Any{&expr.Reject{Type: unix.NFT_REJECT_TCP_RST}})
	if b.family == unix.NFPROTO_INET {
		b.rule(chain, match, []expr.Any{&expr.Reject{Type: unix.NFT_REJECT_ICMPX_UNREACH, Code: unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED}})
	} else {
		const adminProhibited = 13
		b.rule(chain, match, []expr.Any{&expr.Reject{Type: unix.NFT_REJECT_ICMP_UNREACH, Code: adminProhibited}})
	}
}

// Private are networks that aren't on the internet.
var Private = append(prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"), Platform...)

func prefixes(list ...string) (out []netip.Prefix) {
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// The functions below return the parts of a rule. A rule applies if all of its
// conditions hold.

func equal(data []byte) *expr.Cmp {
	return &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data}
}

func meta(key expr.MetaKey, data []byte) []expr.Any {
	return []expr.Any{&expr.Meta{Key: key, Register: 1}, equal(data)}
}

func own() []expr.Any  { return meta(expr.MetaKeyMARK, binaryutil.NativeEndian.PutUint32(Mark)) }
func root() []expr.Any { return meta(expr.MetaKeySKUID, binaryutil.NativeEndian.PutUint32(0)) }

func from(device string) []expr.Any { return meta(expr.MetaKeyIIFNAME, deviceName(device)) }
func into(device string) []expr.Any { return meta(expr.MetaKeyOIFNAME, deviceName(device)) }

// Containers are the only things that use bridges on a runner.
func fromBridge() []expr.Any { return meta(metaKeyIIFKIND, deviceName("bridge")) }
func intoBridge() []expr.Any { return meta(metaKeyOIFKIND, deviceName("bridge")) }

// The nftables package doesn't have these.
const (
	metaKeyIIFKIND expr.MetaKey = 26 // NFT_META_IIFKIND
	metaKeyOIFKIND expr.MetaKey = 27 // NFT_META_OIFKIND
)

func deviceName(s string) []byte {
	name := make([]byte, unix.IFNAMSIZ)
	copy(name, s)
	return name
}

func protocol(number byte) []expr.Any { return meta(expr.MetaKeyL4PROTO, []byte{number}) }

func transport16(offset uint32, value uint16) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: 2},
		equal(binary.BigEndian.AppendUint16(nil, value)),
	}
}

func sourcePort(p uint16) []expr.Any { return transport16(0, p) }
func port(p uint16) []expr.Any       { return transport16(2, p) }

func toLocal() []expr.Any {
	return []expr.Any{
		&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
		equal(binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)),
	}
}

// leaves matches packets that the VM would send on through a device. It works
// before the kernel has chosen one.
func leaves(device string) []expr.Any {
	return []expr.Any{&expr.Fib{Register: 1, FlagDADDR: true, ResultOIFNAME: true}, equal(deviceName(device))}
}

// elsewhere matches packets with a sender that the VM wouldn't reach through
// the device that they came in on.
func elsewhere() []expr.Any {
	return []expr.Any{&expr.Fib{Register: 1, FlagSADDR: true, FlagIIF: true, ResultOIF: true}, equal(make([]byte, 4))}
}

// uplinks reads the devices of the kernel's default routes.
func uplinks(v4, v6 string) (out []string) {
	add := func(file string, find func(f []string) string) {
		data, _ := os.ReadFile(file) // there may be no IPv6
		for line := range strings.Lines(string(data)) {
			if device := find(strings.Fields(line)); device != "" && device != "lo" && !slices.Contains(out, device) {
				out = append(out, device)
			}
		}
	}
	add(v4, func(f []string) string {
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			return ""
		}
		return f[0]
	})
	add(v6, func(f []string) string {
		if len(f) != 10 || strings.Trim(f[0], "0") != "" || f[1] != "00" {
			return ""
		}
		return f[9]
	})
	return out
}

// to matches a destination. A rule for IPv6 never applies in an IPv4 table.
func to(family byte, p netip.Prefix) []expr.Any {
	version, offset := byte(unix.NFPROTO_IPV4), uint32(16)
	if p.Addr().Is6() {
		version, offset = unix.NFPROTO_IPV6, 24
	}
	size := p.Addr().BitLen() / 8
	mask := make([]byte, size)
	for i := range p.Bits() {
		mask[i/8] |= 0x80 >> (i % 8)
	}
	parts := meta(expr.MetaKeyNFPROTO, []byte{version})
	return append(parts,
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: uint32(size)},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: uint32(size), Mask: mask, Xor: make([]byte, size)},
		equal(p.Masked().Addr().AsSlice()),
	)
}

func anyBit(key expr.CtKey, bits uint32) []expr.Any {
	return []expr.Any{
		&expr.Ct{Key: key, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(bits), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
	}
}

func state(bits uint32) []expr.Any { return anyBit(expr.CtKeySTATE, bits) }

// redirected matches connections whose destination a rule changed.
func redirected() []expr.Any {
	const statusDNAT = 1 << 5 // IPS_DST_NAT
	return anyBit(expr.CtKeySTATUS, statusDNAT)
}

func redirect(p uint16) []expr.Any {
	return []expr.Any{
		&expr.Immediate{Register: 1, Data: binary.BigEndian.AppendUint16(nil, p)},
		&expr.Redir{RegisterProtoMin: 1},
	}
}

func verdict(kind expr.VerdictKind) []expr.Any { return []expr.Any{&expr.Verdict{Kind: kind}} }
