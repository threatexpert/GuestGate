package dnsrelay

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"guestgate/internal/routing"
	"guestgate/internal/upstream"
)

func TestBlockedDomainAnswersOnUDPAndTCP(t *testing.T) {
	c, err := upstream.Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	resolver := netip.MustParseAddrPort("192.0.2.53:53")
	if err = c.ConfigureRouting(routing.Rules{}, false, netip.MustParsePrefix("10.0.0.0/24"), resolver.Addr()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	r := New(ctx, c)
	defer func() { cancel(); <-r.Done() }()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 1234, RecursionDesired: true, AuthenticData: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("A.You.Com."), Type: 65, Class: dnsmessage.ClassINET}}}
	query, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := r.OpenTCP(ctx, resolver)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := c.UpdateRoutingRules("[block]\n*.you.com:*"); err != nil {
		t.Fatal(err)
	}
	udp, err := r.Exchange(ctx, resolver, query)
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := queryDNSConn(ctx, conn, query)
	if err != nil || !bytes.Equal(udp, tcp) {
		t.Fatalf("TCP %x, UDP %x, %v", tcp, udp, err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(udp); err != nil || reply.ID != q.ID || !reply.Response || reply.AuthenticData || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 0 || len(reply.Questions) != 1 || reply.Questions[0] != q.Questions[0] {
		t.Fatal(reply, err)
	}
}

func TestResolverRouting(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	target := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	c, err := upstream.Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	rules, err := routing.Parse("DIRECT " + target.String() + "\nBLOCK 192.0.2.53:53")
	if err != nil {
		t.Fatal(err)
	}
	if err = c.ConfigureRouting(rules, false, netip.MustParsePrefix("192.168.1.0/24"), target.Addr()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	r := New(ctx, c)
	defer func() { cancel(); <-r.Done() }()
	blocked := netip.MustParseAddrPort("192.0.2.53:53")
	query := rootNSQuery()
	if _, err = r.Exchange(ctx, blocked, query); !errors.Is(err, routing.ErrBlocked) {
		t.Fatal(err)
	}
	if _, err = r.OpenTCP(ctx, blocked); !errors.Is(err, routing.ErrBlocked) {
		t.Fatal(err)
	}
	go func() {
		var buf [512]byte
		n, addr, err := socket.ReadFromUDP(buf[:])
		if err == nil && bytes.Equal(buf[:n], query) {
			buf[2] |= 0x80
			socket.WriteToUDP(buf[:n], addr)
		}
	}()
	got, err := r.Exchange(ctx, target, query)
	want := bytes.Clone(query)
	want[2] |= 0x80
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("direct DNS: %x, %v", got, err)
	}
}

func TestHostDNSForDirectDomain(t *testing.T) {
	ips, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	for _, full := range []bool{false, true} {
		client, err := upstream.Parse("http://127.0.0.1:1")
		if err != nil {
			t.Fatal(err)
		}
		resolver := netip.MustParseAddrPort("192.0.2.53:53")
		if err = client.ConfigureRouting(routing.Rules{}, full, netip.MustParsePrefix("192.0.2.0/24"), resolver.Addr()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		relay := New(ctx, client)
		t.Cleanup(func() { cancel(); <-relay.Done() })
		conn, err := relay.OpenTCP(ctx, resolver)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if err := client.UpdateRoutingRules("DIRECT localhost:8443"); err != nil {
			t.Fatal(err)
		}
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			req := dnsmessage.Message{Header: dnsmessage.Header{ID: 101, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("LOCALHOST."), Type: typ, Class: dnsmessage.ClassINET}}}
			wire, err := req.Pack()
			if err != nil {
				t.Fatal(err)
			}
			udp, err := relay.Exchange(ctx, resolver, wire)
			if err != nil {
				t.Fatal(err)
			}
			tcp, err := queryDNSConn(ctx, conn, wire)
			if err != nil {
				t.Fatal(err)
			}
			for _, answer := range [][]byte{udp, tcp} {
				var msg dnsmessage.Message
				if err := msg.Unpack(answer); err != nil || msg.RCode != dnsmessage.RCodeSuccess || msg.ID != req.ID {
					t.Fatal(msg, err)
				}
				var got []netip.Addr
				for _, rr := range msg.Answers {
					switch v := rr.Body.(type) {
					case *dnsmessage.AResource:
						got = append(got, netip.AddrFrom4(v.A))
					case *dnsmessage.AAAAResource:
						got = append(got, netip.AddrFrom16(v.AAAA))
					default:
						t.Fatal(rr)
					}
				}
				if full {
					if typ == dnsmessage.TypeAAAA {
						if len(got) != 0 {
							t.Fatal("unexpected synthetic AAAA", got)
						}
					} else {
						routes := client.Routes()
						if len(got) != 1 || !routes.FakeIPs.Contains(got[0]) {
							t.Fatal("expected synthetic address", got)
						}
						for _, p := range []uint16{8443, 443} {
							target, err := routes.FakeIPs.Target(netip.AddrPortFrom(got[0], p))
							want := routing.Proxy
							if p == 8443 {
								want = routing.Direct
							}
							if err != nil || routes.Target(target) != want {
								t.Fatal("wrong FakeIP route", target, err)
							}
						}
					}
					continue
				}
				var want []netip.Addr
				for _, ip := range ips {
					ip = ip.Unmap()
					if (typ == dnsmessage.TypeA) == ip.Is4() {
						want = append(want, ip)
					}
				}
				slices.SortFunc(got, netip.Addr.Compare)
				slices.SortFunc(want, netip.Addr.Compare)
				if !slices.Equal(got, want) {
					t.Fatalf("full=%v type=%v got %s, host %s", full, typ, got, want)
				}
				for _, ip := range got {
					routes := client.Routes()
					if routes.Target(netip.AddrPortFrom(ip, 8443).String()) != routing.Proxy || routes.Target(netip.AddrPortFrom(ip, 443).String()) != routing.Proxy {
						t.Fatal("wrong port routing for", ip)
					}
				}
			}
		}
		if full {
			continue
		}
		if err := client.UpdateRoutingRules("DIRECT localhost:8443\nDIRECT 127.0.0.0/8:8443\nDIRECT [::1]:8443"); err != nil {
			t.Fatal(err)
		}
		for _, ip := range ips {
			if ip.IsLoopback() {
				routes := client.Routes()
				if routes.Target(netip.AddrPortFrom(ip.Unmap(), 8443).String()) != routing.Direct || routes.Target(netip.AddrPortFrom(ip.Unmap(), 443).String()) != routing.Proxy {
					t.Fatal("IP rule did not select only the requested port", ip)
				}
			}
		}
		if err := client.UpdateRoutingRules("BLOCK localhost:*"); err != nil {
			t.Fatal(err)
		}
		for _, ip := range ips {
			if client.Routes().Target(netip.AddrPortFrom(ip.Unmap(), 8443).String()) != routing.Block {
				t.Fatal("cached IP ignored live block", ip)
			}
		}
	}
}
