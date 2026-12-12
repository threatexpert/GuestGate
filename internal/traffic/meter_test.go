package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func packet4(src, dst netip.AddrPort, proto byte, size int) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	p[9] = proto
	binary.BigEndian.PutUint16(p[2:], uint16(size))
	copy(p[12:16], src.Addr().AsSlice())
	copy(p[16:20], dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(p[20:], src.Port())
	binary.BigEndian.PutUint16(p[22:], dst.Port())
	return p
}
func TestFlowAttributionAndFiltering(t *testing.T) {
	var m Meter
	g := netip.MustParseAddrPort("10.0.0.9:2000")
	peer := netip.MustParseAddrPort("192.0.2.11:443")
	m.Observe(0x0800, packet4(g, peer, 6, 40), true)
	m.Observe(0x0800, packet4(peer, g, 6, 1400), false)
	m.Observe(0x0800, packet4(g, peer, 17, 1000), true)
	unknown := netip.MustParseAddrPort("192.0.2.55:443")
	m.Observe(0x0800, packet4(g, unknown, 6, 100), true)
	name := dnsmessage.MustNewName("Update.Example.")
	alias := dnsmessage.MustNewName("cdn.example.")
	q := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: name, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}, Answers: []dnsmessage.Resource{
		{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: alias}},
		{Header: dnsmessage.ResourceHeader{Name: alias, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: peer.Addr().As4()}},
		{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("unrelated.example."), Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: unknown.Addr().As4()}}}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	m.DNS(wire)
	all := m.Page(Query{})
	if all.Total != 2 || all.Rows[0].Target != "update.example" || all.Rows[0].Count != 2 || all.Rows[0].Up != 1040 || all.Rows[0].Down != 1400 || all.Rows[1].Target != unknown.Addr().String() {
		t.Fatal(all)
	}
	filtered := m.Page(Query{Hidden: "*.example"})
	if filtered.Total != 1 || filtered.HiddenFlows != 2 {
		t.Fatal(filtered)
	}
	detail := m.Page(Query{Flows: true, Target: "update.example", Sort: "up", Hidden: peer.Addr().String(), ShowHidden: true})
	if detail.Total != 2 || detail.Rows[0].Protocol != "UDP" || !detail.Rows[0].Hidden || detail.Rows[1].Guest != g.String() || detail.Rows[1].Peer != peer.String() || detail.Rows[1].Down != 1400 {
		t.Fatal(detail)
	}
}
func TestIPv6FragmentAndHiddenFile(t *testing.T) {
	var m Meter
	p := make([]byte, 64)
	p[0] = 0x60
	p[6] = 44
	p[40] = 17
	binary.BigEndian.PutUint16(p[4:], 24)
	p[43] = 1
	p[47] = 7
	copy(p[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())
	copy(p[24:40], netip.MustParseAddr("2001:db8::2").AsSlice())
	binary.BigEndian.PutUint16(p[48:], 1234)
	binary.BigEndian.PutUint16(p[50:], 53)
	m.Observe(0x86dd, p, true)
	p[43] = 16
	clear(p[48:])
	m.Observe(0x86dd, p, true)
	page := m.Page(Query{Flows: true})
	if page.Total != 1 || page.Rows[0].Peer != "[2001:db8::2]:53" || page.Rows[0].Up != 128 {
		t.Fatal(page)
	}
	s, err := NormalizeHidden("\uFEFF*.Example.Org.\r\n2001:0db8::1\n*.example.org")
	if err != nil || s != "*.example.org\n2001:db8::1" {
		t.Fatal(s, err)
	}
	if _, err = NormalizeHidden("ok.example\n*.1.2.3"); err == nil {
		t.Fatal("accepted wildcard IP")
	}
}

func TestProxyTargetOnWireTuple(t *testing.T) {
	var m Meter
	g := netip.MustParseAddrPort("10.0.0.9:2000")
	p := netip.MustParseAddrPort("10.0.0.1:3080")
	m.Observe(0x0800, packet4(g, p, 6, 40), true)
	m.ProxyTarget(g, p, 6, "Site.Example:443")
	m.Observe(0x0800, packet4(p, g, 6, 1400), false)
	rows := m.Page(Query{Flows: true}).Rows
	if len(rows) != 1 || rows[0].Target != "site.example" || rows[0].Peer != p.String() || rows[0].Down != 1400 || rows[0].Up != 40 {
		t.Fatal(rows)
	}
	m.ProxyTarget(g, p, 6, "other.example:443")
	if got := m.Page(Query{}).Rows[0].Target; got != "10.0.0.1" {
		t.Fatal(got)
	}
}
