package fakeip

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"net/netip"
	"testing"
)

func TestAnswersAndReservedRange(t *testing.T) {
	subnet := netip.MustParsePrefix("198.18.4.0/24")
	table := New(subnet, netip.MustParseAddr("9.9.9.9"))
	overlap := New(subnet, netip.MustParseAddr("198.19.1.1"))
	if _, err := overlap.WithPolicy(nil, nil, nil, false); err == nil {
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
		out, handled := table.Answer(t.Context(), wire, false)
		if handled {
			if err := reply.Unpack(out); err != nil {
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

func TestHostAnswers(t *testing.T) {
	table := New(netip.MustParsePrefix("192.168.0.0/24"), netip.Addr{})
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("host.example."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}
	req := dnsmessage.Message{Questions: []dnsmessage.Question{q}}
	template := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: req.Questions}
	ask := func(ips []netip.Addr, problem error, tcp bool) dnsmessage.Message {
		t.Helper()
		wire, ok := table.hostAnswer(t.Context(), "host.example", req, template, tcp, func(context.Context, string, string) ([]netip.Addr, error) { return ips, problem })
		var msg dnsmessage.Message
		if !ok || msg.Unpack(wire) != nil {
			t.Fatal("invalid host answer")
		}
		return msg
	}
	if got := ask(nil, &net.DNSError{IsNotFound: true}, false); got.RCode != dnsmessage.RCodeNameError {
		t.Fatal(got)
	}
	if got := ask(nil, errors.New("host resolver unavailable"), false); got.RCode != dnsmessage.RCodeServerFailure {
		t.Fatal(got)
	}
	if got := ask([]netip.Addr{netip.IPv6Loopback()}, nil, false); got.RCode != dnsmessage.RCodeSuccess || len(got.Answers) != 0 {
		t.Fatal(got)
	}
	var ips []netip.Addr
	for i := 1; i < 60; i++ {
		ips = append(ips, netip.MustParseAddr(fmt.Sprintf("198.18.0.%d", i)))
	}
	if got := ask(ips, nil, false); !got.Truncated || len(got.Answers) != 0 {
		t.Fatal(got)
	}
	if got := ask(ips, nil, true); got.Truncated || len(got.Answers) != len(ips) {
		t.Fatal(got)
	}
	peer := netip.AddrPortFrom(ips[0], 8443)
	if target, err := table.Target(peer); err != nil || target != peer.String() {
		t.Fatal("host address treated as synthetic", target, err)
	}
}
