package resolver

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func pack(t testing.TB, m dnsmessage.Message) []byte {
	t.Helper()
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ask(t testing.TB, id uint16, name string, typ dnsmessage.Type) []byte {
	return pack(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}},
	})
}

func header(name string, typ dnsmessage.Type) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET, TTL: 60}
}

func TestReadQuery(t *testing.T) {
	q := readQuery(ask(t, 7, "Registry.Example.COM.", dnsmessage.TypeAAAA))
	if len(q.questions) != 1 || q.questions[0].name != "registry.example.com" || q.questions[0].typ != "AAAA" {
		t.Errorf("got %+v", q)
	}
	if q.local() != nil {
		t.Error("an ordinary query was answered here")
	}
	for _, msg := range [][]byte{nil, {1}, make([]byte, 12), bytes.Repeat([]byte{0xff}, 40)} {
		if q := readQuery(msg); len(q.questions) != 0 || q.local() != nil || q.failure() != nil {
			t.Errorf("%x was read as %+v", msg, q)
		}
	}
}

func TestServiceRecords(t *testing.T) {
	for _, typ := range []dnsmessage.Type{typeSVCB, typeHTTPS} {
		var m dnsmessage.Message
		if err := m.Unpack(readQuery(ask(t, 7, "example.com.", typ)).local()); err != nil {
			t.Fatal(err)
		}
		if m.ID != 7 || !m.Response || m.RCode != dnsmessage.RCodeSuccess || len(m.Questions) != 1 || len(m.Answers) != 0 {
			t.Errorf("got %+v", m)
		}
	}

	name := "example.com."
	https := dnsmessage.Resource{Header: header(name, typeHTTPS), Body: &dnsmessage.UnknownResource{Type: typeHTTPS, Data: []byte{0, 1, 0}}}
	a := dnsmessage.Resource{Header: header(name, dnsmessage.TypeA), Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}
	msg := pack(t, dnsmessage.Message{
		Header:      dnsmessage.Header{ID: 9, Response: true},
		Questions:   []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: 255, Class: dnsmessage.ClassINET}},
		Answers:     []dnsmessage.Resource{https, a},
		Additionals: []dnsmessage.Resource{https},
	})
	got := readAnswer(msg)
	if !slices.Equal(got.addrs, []netip.Addr{netip.MustParseAddr("192.0.2.1")}) {
		t.Errorf("addresses are %v", got.addrs)
	}
	var m dnsmessage.Message
	if err := m.Unpack(got.stripped(msg)); err != nil {
		t.Fatal(err)
	}
	if m.ID != 9 || len(m.Answers) != 1 || m.Answers[0].Header.Type != dnsmessage.TypeA || len(m.Additionals) != 0 {
		t.Errorf("got %+v", m)
	}
}

func TestReadAnswer(t *testing.T) {
	msg := pack(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 1, Response: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("www.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{Header: header("www.example.com.", dnsmessage.TypeCNAME), Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("cdn.example.net.")}},
			{Header: header("cdn.example.net.", dnsmessage.TypeA), Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}},
			{Header: header("cdn.example.net.", dnsmessage.TypeAAAA), Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()}},
		},
	})
	a := readAnswer(msg)
	if a.result != "NOERROR" || len(a.addrs) != 2 || a.addrs[1].String() != "2001:db8::1" {
		t.Errorf("got %+v", a)
	}
	if !bytes.Equal(a.stripped(msg), msg) {
		t.Error("an answer with nothing to remove was changed")
	}
	if got := readAnswer(readQuery(ask(t, 1, "x.example.", dnsmessage.TypeA)).failure()); got.result != "SERVFAIL" {
		t.Errorf("got %+v", got)
	}
}

func TestLooksLikeQuery(t *testing.T) {
	if !looksLikeQuery(ask(t, 1, "example.com.", dnsmessage.TypeA)) {
		t.Error("a query was not recognized")
	}
	for _, s := range []string{"SSH-2.0-OpenSSH_9.6", "GET / HTTP/1.1\r\nHost", "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03abcd"} {
		if looksLikeQuery([]byte(s)[2:]) {
			t.Errorf("%q was taken for DNS", s)
		}
	}
}

func FuzzMessages(f *testing.F) {
	f.Add(ask(f, 1, "example.com.", dnsmessage.TypeA))
	f.Add(ask(f, 1, "example.com.", typeHTTPS))
	f.Fuzz(func(t *testing.T, msg []byte) {
		q := readQuery(msg)
		q.local()
		q.failure()
		a := readAnswer(msg)
		out := a.stripped(msg)
		if a.remove && readAnswer(out).remove {
			t.Errorf("records are left in %x", out)
		}
	})
}

func TestTargets(t *testing.T) {
	a := answer{aliases: []alias{{"b.example", "c.example"}, {"a.example", "b.example"}, {"x.example", "y.example"}}}
	if got := a.targets("a.example"); !slices.Equal(got, []string{"b.example", "c.example"}) {
		t.Errorf("got %q", got)
	}
	loop := answer{aliases: []alias{{"a.example", "b.example"}, {"b.example", "a.example"}}}
	if got := loop.targets("a.example"); len(got) != 2 {
		t.Errorf("a loop gives %q", got)
	}
}
