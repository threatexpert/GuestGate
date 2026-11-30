package fakeip

import (
	"golang.org/x/net/dns/dnsmessage"
	"net/netip"
	"testing"
)

func TestAnswersAndReservedRange(t *testing.T) {
	subnet := netip.MustParsePrefix("198.18.4.0/24")
	table, err := New(true, subnet, netip.MustParseAddr("9.9.9.9"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = New(true, subnet, netip.MustParseAddr("198.19.1.1")); err == nil {
		t.Fatal("DNS overlaps remaining pool")
	}
	question := dnsmessage.Question{Name: dnsmessage.MustNewName("MiXeD.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	ask := func(q dnsmessage.Question, extras ...dnsmessage.Resource) (reply dnsmessage.Message, handled bool) {
		t.Helper()
		msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 17, RecursionDesired: true}, Questions: []dnsmessage.Question{q}, Additionals: extras}
		wire, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		out, handled := table.Answer(wire)
		if handled {
			if err = reply.Unpack(out); err != nil {
				t.Fatal(err)
			}
		}
		return reply, handled
	}
	reply, ok := ask(question)
	if !ok || reply.ID != 17 || !reply.Response || len(reply.Answers) != 1 {
		t.Fatal(reply)
	}
	ip := netip.AddrFrom4(reply.Answers[0].Body.(*dnsmessage.AResource).A)
	if !netip.MustParsePrefix("198.19.0.0/16").Contains(ip) {
		t.Fatal(ip)
	}
	target, err := table.Target(netip.AddrPortFrom(ip, 443))
	if err != nil || target != "mixed.example:443" {
		t.Fatal(target, err)
	}
	question.Name = dnsmessage.MustNewName("mixed.example.")
	reply, _ = ask(question)
	if reply.Answers[0].Body.(*dnsmessage.AResource).A != ip.As4() {
		t.Fatal("unstable mapping")
	}
	opt := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: 1232, TTL: 1 << 15, Type: dnsmessage.TypeOPT}, Body: &dnsmessage.OPTResource{}}
	if _, handled := ask(question, opt); handled {
		t.Fatal("DNSSEC query synthesized")
	}
	question.Type = dnsmessage.TypeAAAA
	if reply, ok = ask(question); !ok || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 0 {
		t.Fatal("expected empty IPv6 answer")
	}
	question.Type = dnsmessage.TypeTXT
	if _, ok = ask(question); ok {
		t.Fatal("intercepted TXT")
	}
	if _, err := table.Target(netip.MustParseAddrPort("198.19.0.0:80")); err == nil {
		t.Fatal("unassigned synthetic address forwarded")
	}
	peer := netip.MustParseAddrPort("192.168.1.10:80")
	if target, err := table.Target(peer); err != nil || target != peer.String() {
		t.Fatal(target, err)
	}
}
