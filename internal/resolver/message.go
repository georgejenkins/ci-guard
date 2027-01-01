package resolver

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const headerSize = 12

// These record types tell a client to use another port, address or protocol,
// or to hide the server's name. Clients work without them.
const (
	typeSVCB  dnsmessage.Type = 64
	typeHTTPS dnsmessage.Type = 65
)

type question struct {
	name, typ string
	raw       dnsmessage.Question
}

// query is what a program asked.
type query struct {
	header    dnsmessage.Header
	questions []question
	// options are the program's limits, or nil if it sent none.
	options *dnsmessage.ResourceHeader
	msg     []byte // the whole message
}

// readQuery returns no questions if the message can't be read.
func readQuery(msg []byte) query {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || h.Response {
		return query{}
	}
	list, err := p.AllQuestions()
	if err != nil {
		return query{}
	}
	q := query{header: h, msg: msg}
	for _, raw := range list {
		q.questions = append(q.questions, question{hostname(raw.Name), typeName(raw.Type), raw})
	}
	if p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return q
	}
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			return q
		}
		if h.Type == dnsmessage.TypeOPT {
			q.options = &h
		}
		if p.SkipAdditional() != nil {
			return q
		}
	}
}

// plain reports whether this is an ordinary lookup of one name.
func (q query) plain() bool {
	return len(q.questions) == 1 && q.header.OpCode == 0 && q.questions[0].raw.Class == dnsmessage.ClassINET
}

// clean returns the same lookup with nothing else that a program could have
// put into its message.
func (q query) clean() []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{
		ID: q.header.ID, RecursionDesired: true, AuthenticData: q.header.AuthenticData, CheckingDisabled: q.header.CheckingDisabled,
	}}
	name, err := dnsmessage.NewName(strings.TrimSuffix(q.questions[0].name, ".") + ".")
	if err != nil {
		return nil
	}
	m.Questions = []dnsmessage.Question{{Name: name, Type: q.questions[0].raw.Type, Class: dnsmessage.ClassINET}}
	q.addOptions(&m)
	out, err := m.Pack()
	if err != nil {
		return nil
	}
	return out
}

func (q query) addOptions(m *dnsmessage.Message) {
	if q.options == nil {
		return
	}
	h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: q.options.Class}
	if q.options.DNSSECAllowed() {
		h.TTL = 1 << 15
	}
	m.Additionals = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.OPTResource{}}}
}

func hostname(n dnsmessage.Name) string {
	s := strings.ToLower(strings.TrimSuffix(n.String(), "."))
	if s == "" {
		return "."
	}
	return s
}

// local returns the answer to a query for the record types that are always
// removed: the name has none. Other queries go to their server.
func (q query) local() []byte {
	if len(q.questions) != 1 || q.header.OpCode != 0 {
		return nil
	}
	if t := q.questions[0].raw.Type; t != typeSVCB && t != typeHTTPS {
		return nil
	}
	return q.reply(dnsmessage.RCodeSuccess)
}

// failure tells the program that its server could not be reached.
func (q query) failure() []byte {
	if len(q.questions) == 0 {
		return nil
	}
	return q.reply(dnsmessage.RCodeServerFailure)
}

func (q query) reply(code dnsmessage.RCode) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{
		ID: q.header.ID, Response: true, OpCode: q.header.OpCode, RCode: code,
		RecursionDesired: q.header.RecursionDesired, RecursionAvailable: true,
	}}
	for _, question := range q.questions {
		m.Questions = append(m.Questions, question.raw)
	}
	q.addOptions(&m)
	out, err := m.Pack()
	if err != nil {
		return nil
	}
	return out
}

// answer is what a program was told.
type answer struct {
	result  string
	addrs   []netip.Addr
	aliases []alias
	remove  bool // it holds records to remove
}

// alias says that name is another name for target.
type alias struct{ name, target string }

const (
	maxAddrs   = 64
	maxAliases = 16 // in one answer
)

func readAnswer(msg []byte) answer {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return answer{}
	}
	a := answer{result: resultName(h.RCode)}
	if p.SkipAllQuestions() != nil {
		return a
	}
	for {
		r, err := p.AnswerHeader()
		if err != nil {
			break
		}
		switch r.Type {
		case dnsmessage.TypeA:
			body, err := p.AResource()
			if err != nil {
				return a
			}
			a.add(netip.AddrFrom4(body.A))
			continue
		case dnsmessage.TypeAAAA:
			body, err := p.AAAAResource()
			if err != nil {
				return a
			}
			a.add(netip.AddrFrom16(body.AAAA).Unmap())
			continue
		case dnsmessage.TypeCNAME:
			body, err := p.CNAMEResource()
			if err != nil {
				return a
			}
			if len(a.aliases) < maxAliases {
				a.aliases = append(a.aliases, alias{hostname(r.Name), hostname(body.CNAME)})
			}
			continue
		case typeSVCB, typeHTTPS:
			a.remove = true
		}
		if p.SkipAnswer() != nil {
			return a
		}
	}
	if p.SkipAllAuthorities() != nil {
		return a
	}
	for {
		r, err := p.AdditionalHeader()
		if err != nil {
			return a
		}
		a.remove = a.remove || r.Type == typeSVCB || r.Type == typeHTTPS
		if p.SkipAdditional() != nil {
			return a
		}
	}
}

func (a *answer) add(addr netip.Addr) {
	if len(a.addrs) < maxAddrs {
		a.addrs = append(a.addrs, addr)
	}
}

// inside reports whether every address is the VM itself.
func (a answer) inside() bool {
	return len(a.addrs) > 0 && !slices.ContainsFunc(a.addrs, func(ip netip.Addr) bool { return !ip.IsLoopback() })
}

// truncated reports whether a server left out part of its answer.
func truncated(msg []byte) bool { return len(msg) < headerSize || msg[2]&2 != 0 }

// targets returns the names that a name leads to.
func (a answer) targets(name string) (out []string) {
	for range a.aliases {
		i := slices.IndexFunc(a.aliases, func(x alias) bool { return x.name == name })
		if i < 0 {
			break
		}
		name = a.aliases[i].target
		out = append(out, name)
	}
	return out
}

// stripped returns the message without SVCB and HTTPS records. Any other
// message is returned as it is.
func (a answer) stripped(msg []byte) []byte {
	if !a.remove {
		return msg
	}
	failed := append([]byte(nil), msg[:headerSize]...)
	failed[3] = failed[3]&0xf0 | byte(dnsmessage.RCodeServerFailure)
	clear(failed[4:]) // it holds no records
	var m dnsmessage.Message
	if err := m.Unpack(msg); err != nil {
		return failed
	}
	filter := func(list []dnsmessage.Resource) []dnsmessage.Resource {
		var out []dnsmessage.Resource
		for _, r := range list {
			if r.Header.Type != typeSVCB && r.Header.Type != typeHTTPS {
				out = append(out, r)
			}
		}
		return out
	}
	m.Answers, m.Additionals = filter(m.Answers), filter(m.Additionals)
	out, err := m.Pack()
	if err != nil {
		return failed
	}
	return out
}

func messageID(msg []byte) uint16 {
	if len(msg) < 2 {
		return 0
	}
	return binary.BigEndian.Uint16(msg)
}

// looksLikeQuery tells a DNS query from other protocols by its header.
func looksLikeQuery(header []byte) bool {
	const response, reserved = 0x80, 0x40
	return header[2]&response == 0 && header[3]&reserved == 0 &&
		binary.BigEndian.Uint16(header[4:]) == 1 && binary.BigEndian.Uint16(header[6:]) == 0
}

var typeNames = map[dnsmessage.Type]string{typeSVCB: "SVCB", typeHTTPS: "HTTPS", 255: "ANY", 257: "CAA", 43: "DS", 48: "DNSKEY"}

func typeName(t dnsmessage.Type) string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	if s, ok := strings.CutPrefix(t.String(), "Type"); ok {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}

func resultName(c dnsmessage.RCode) string {
	switch c {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	}
	return "RCODE" + strconv.Itoa(int(c))
}

// checkName is a name that no program can guess. The .invalid domain never
// exists.
func checkName() string { return strings.ToLower(rand.Text()) + ".ci-guard.invalid" }

func checkQuery(name string) []byte {
	m := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}}}
	out, err := m.Pack()
	if err != nil {
		panic(err) // the message is fixed
	}
	return out
}
