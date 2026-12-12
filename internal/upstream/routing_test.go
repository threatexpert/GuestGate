package upstream

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"guestgate/internal/routing"
)

func TestWildcardBlockWithAndWithoutFullFakeIP(t *testing.T) {
	for _, mode := range []struct {
		name string
		full bool
	}{{"selective", false}, {"full", true}} {
		t.Run(mode.name, func(t *testing.T) {
			c, err := Parse("http://127.0.0.1:1")
			if err != nil {
				t.Fatal(err)
			}
			rules, err := routing.Parse("[block]\n*.you.com:*\n*.port.example:443")
			if err != nil {
				t.Fatal(err)
			}
			if err := c.ConfigureRouting(rules, mode.full, netip.MustParsePrefix("10.0.0.0/24"), netip.MustParseAddr("192.0.2.53")); err != nil {
				t.Fatal(err)
			}
			query := func(name string, typ dnsmessage.Type) (dnsmessage.Message, bool) {
				t.Helper()
				q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, Type: typ}}}
				b, err := q.Pack()
				if err != nil {
					t.Fatal(err)
				}
				b, handled := c.Routes().FakeIPs.Answer(t.Context(), b, false)
				var reply dnsmessage.Message
				if handled {
					if err := reply.Unpack(b); err != nil {
						t.Fatal(err)
					}
					if !reply.Response || reply.RCode != dnsmessage.RCodeSuccess {
						t.Fatalf("DNS reply: %+v", reply)
					}
				}
				return reply, handled
			}
			for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeTXT, 65} {
				reply, handled := query("a.you.com.", typ)
				if !handled || len(reply.Answers) != 0 {
					t.Fatalf("%v: expected NODATA, got %+v", typ, reply)
				}
			}
			v4, handled := query("a.port.example.", dnsmessage.TypeA)
			if !handled || len(v4.Answers) != 1 {
				t.Fatalf("A reply: %+v", v4)
			}
			addr := netip.AddrFrom4(v4.Answers[0].Body.(*dnsmessage.AResource).A)
			if !c.Routes().FakeIPs.Contains(addr) || v4.Answers[0].Header.TTL != 0 {
				t.Fatalf("unexpected synthetic answer: %+v", v4.Answers[0])
			}
			v6, handled := query("a.you.com.", dnsmessage.TypeAAAA)
			if !handled || len(v6.Answers) != 0 {
				t.Fatalf("AAAA reply: %+v", v6)
			}
			if c.Routes().Rules.Target("a.port.example:80", false) != routing.Proxy {
				t.Fatal("unrelated port blocked")
			}
			peer := netip.AddrPortFrom(addr, 443)
			target, err := c.Routes().FakeIPs.Target(peer)
			if err != nil || target != "a.port.example:443" {
				t.Fatalf("target %q, %v", target, err)
			}
			if _, err = c.DialGuestTCP(t.Context(), target, "guest"); !errors.Is(err, routing.ErrBlocked) {
				t.Fatalf("TCP: %v", err)
			}
			if _, err = c.DialGuestPacket(t.Context(), peer); !errors.Is(err, routing.ErrBlocked) {
				t.Fatalf("UDP: %v", err)
			}
			if _, handled := query("you.com.", dnsmessage.TypeA); handled != mode.full || c.Routes().Rules.Target("you.com:443", false) != routing.Proxy {
				t.Fatal("wildcard matched its base domain")
			}
		})
	}
}

func TestGuestRouting(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	client, err := Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	port := tcp.Addr().(*net.TCPAddr).Port
	rules, err := routing.Parse("DIRECT 127.0.0.0/8:" + strconv.Itoa(port) + "\nDIRECT localhost:*\nBLOCK *:443")
	if err != nil {
		t.Fatal(err)
	}
	if err = client.ConfigureRouting(rules, false, netip.MustParsePrefix("192.0.2.0/24"), netip.MustParseAddr("192.0.2.53")); err != nil {
		t.Fatal(err)
	}
	registry := client.TrackConnections()
	defer registry.Close()
	conn, err := client.DialGuestTCP(t.Context(), tcp.Addr().String(), "guest")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	host, err := tcp.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	deadline := time.Now().Add(5 * time.Second)
	host.SetDeadline(deadline)
	if _, err = conn.Write([]byte("d")); err != nil {
		t.Fatal(err)
	}
	var buf [8]byte
	if _, err = io.ReadFull(host, buf[:1]); err != nil || buf[0] != 'd' {
		t.Fatal("direct TCP", err)
	}
	query := func(name string) ([]byte, bool) {
		q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		b, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return client.Routes().FakeIPs.Answer(t.Context(), b, false)
	}
	if _, ok := query("unmatched.example."); ok {
		t.Fatal("unrelated name synthesized")
	}
	b, ok := query("localhost.")
	var reply dnsmessage.Message
	if !ok || reply.Unpack(b) != nil || len(reply.Answers) != 1 {
		t.Fatal("missing selective DNS answer")
	}
	ip := netip.AddrFrom4(reply.Answers[0].Body.(*dnsmessage.AResource).A)
	peer := netip.AddrPortFrom(ip, udp.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	if _, err = client.DialGuestTCP(t.Context(), "localhost:443", "guest"); !errors.Is(err, routing.ErrBlocked) {
		t.Fatal(err)
	}
	if _, err = client.DialGuestPacket(t.Context(), netip.AddrPortFrom(ip, 443)); !errors.Is(err, routing.ErrBlocked) {
		t.Fatal(err)
	}
	if _, err = client.DialGuestPacket(t.Context(), netip.MustParseAddrPort("192.0.2.1:123")); !errors.Is(err, ErrHTTPUDPUnsupported) {
		t.Fatal("unmatched UDP did not use proxy", err)
	}
	// DNS selection alone must not open a host UDP socket. Use a distinct
	// unmatched port even if UDP and TCP happened to pick the same number.
	if _, err = client.DialGuestPacket(t.Context(), netip.AddrPortFrom(ip, 8000)); !errors.Is(err, ErrHTTPUDPUnsupported) {
		t.Fatalf("DNS-only rule bypassed proxy: %v", err)
	}
	if err = client.UpdateRoutingRules("DIRECT localhost:*\nDIRECT " + peer.String() + "\nBLOCK *:443"); err != nil {
		t.Fatal(err)
	}
	pc, err := client.DialGuestPacket(t.Context(), peer)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if got := pc.(*directPacket).RemoteAddr().(*net.UDPAddr).AddrPort(); got != peer || !ip.IsLoopback() {
		t.Fatalf("host lookup or direct socket returned the wrong peer: %s, %s", ip, got)
	}
	pc.SetDeadline(deadline)
	udp.SetDeadline(deadline)
	if _, err = pc.WriteTo([]byte("ping"), net.UDPAddrFromAddrPort(peer)); err != nil {
		t.Fatal(err)
	}
	n, from, err := udp.ReadFromUDP(buf[:])
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatal("direct UDP", err)
	}
	if _, err = udp.WriteToUDP([]byte("pong"), from); err != nil {
		t.Fatal(err)
	}
	n, src, err := pc.ReadFrom(buf[:])
	if err != nil || src.String() != peer.String() || string(buf[:n]) != "pong" {
		t.Fatal("UDP reply", src, err)
	}
	if rows := registry.Page(0, "", ""); rows.Total != 2 || rows.Controls != 0 {
		t.Fatal(rows)
	}
	registry.Close()
	if _, err = pc.WriteTo(nil, net.UDPAddrFromAddrPort(peer)); err == nil {
		t.Fatal("UDP socket survived reset")
	}
}

// Exercise the connection path with a synthetic peer and an unreachable upstream.
func TestFullFakeIPDirectTCP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).AddrPort().Port()
	raw := "DIRECT localhost:" + strconv.Itoa(int(port))
	rules, err := routing.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if err = c.ConfigureRouting(rules, true, netip.MustParsePrefix("10.0.0.0/24"), netip.MustParseAddr("192.0.2.53")); err != nil {
		t.Fatal(err)
	}
	q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("localhost."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	routes := c.Routes()
	answer, ok := routes.FakeIPs.Answer(t.Context(), wire, false)
	var msg dnsmessage.Message
	if !ok || msg.Unpack(answer) != nil || len(msg.Answers) != 1 {
		t.Fatal("missing synthetic answer")
	}
	ip := netip.AddrFrom4(msg.Answers[0].Body.(*dnsmessage.AResource).A)
	target, err := routes.FakeIPs.Target(netip.AddrPortFrom(ip, port))
	if err != nil || target != net.JoinHostPort("localhost", strconv.Itoa(int(port))) {
		t.Fatal(target, err)
	}
	conn, err := c.DialGuestTCP(t.Context(), target, "guest")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.RemoteAddr().String() != ln.Addr().String() {
		t.Fatal("unexpected direct peer", conn.RemoteAddr())
	}
}

func TestAppModeDefaultAndDirect(t *testing.T) {
	c, err := Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	subnet := netip.MustParsePrefix("10.0.0.0/24")
	gw := netip.MustParseAddr("10.0.0.1")
	mode := routing.AppProxy{Enabled: true}
	if err = c.ConfigureMode(routing.Rules{}, true, mode, subnet, gw); err != nil {
		t.Fatal(err)
	}
	checkBlocked := func(target string) {
		t.Helper()
		if _, err := c.DialGuestTCP(t.Context(), target, "guest"); !errors.Is(err, routing.ErrBlocked) {
			t.Fatal(target, err)
		}
		if _, err := c.DialGuestPacket(t.Context(), netip.MustParseAddrPort(target)); !errors.Is(err, routing.ErrBlocked) {
			t.Fatal(target, err)
		}
	}
	checkBlocked("127.0.0.1:8080")
	checkBlocked("[::1]:8000")
	next, err := Parse("127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	next.InheritRoutes(c)
	c = next
	if err = c.UpdateRoutingRules("DIRECT 127.0.0.0/8:8080\nBLOCK 127.0.0.2:*"); err != nil {
		t.Fatal(err)
	}
	r := c.Routes()
	if a := r.AppEndpoint(); a != "guestgate.test:3080" || !r.FakeIP {
		t.Fatal(a, r.FakeIP)
	}
	if r.rawAction("127.0.0.1:8080") != routing.Direct || r.Target("remote.test:8080") != routing.Proxy {
		t.Fatal("unexpected action")
	}
	checkBlocked("127.0.0.1:8081")
	checkBlocked("127.0.0.2:8080")
	// Profiles written before the direct fallback was removed must still block.
	var legacy routing.AppProxy
	if err = json.Unmarshal([]byte("{\"Enabled\":true,\"AllowDirect\":true}"), &legacy); err != nil {
		t.Fatal(err)
	}
	if err = c.ConfigureMode(r.Rules, false, legacy, subnet, gw); err != nil {
		t.Fatal(err)
	}
	checkBlocked("127.0.0.2:8080")
	checkBlocked("127.0.0.1:8081")
	if c.Routes().rawAction("127.0.0.1:8080") != routing.Direct {
		t.Fatal("explicit direct rule ignored")
	}
	for _, bad := range []string{"abc:0", "*:3000", "127.0.0.1:1234", "bad:53", "bad:80", "bad:100000", "bad..:4000", "http://guest:3080"} {
		mode.Address = bad
		if _, _, err := mode.Endpoint(); err == nil {
			t.Fatal("invalid address accepted", bad)
		}
	}
}
