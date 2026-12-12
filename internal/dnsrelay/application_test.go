package dnsrelay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"guestgate/internal/routing"
	"guestgate/internal/upstream"
)

func TestApplicationDNS(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		testApplicationDNS(t, "", "GuestGate.TeSt", "VM.Gate")
	})
	t.Run("custom", func(t *testing.T) {
		testApplicationDNS(t, "VM.Gate:4000", "vM.gatE", "guestgate.test")
	})
}

func testApplicationDNS(t *testing.T, address, alias, other string) {
	c, err := upstream.Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	resolver := netip.MustParseAddrPort("192.0.2.53:53")
	gateway := netip.MustParseAddr("10.0.0.1")
	mode := routing.AppProxy{Enabled: true, Address: address}
	if err = c.ConfigureMode(routing.Rules{}, false, mode, netip.MustParsePrefix("10.0.0.0/24"), resolver.Addr()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	r := New(ctx, c)
	defer func() { cancel(); <-r.Done() }()
	r.Gateway = func() netip.Addr { return gateway }
	query := func(name string) []byte {
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 43, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
		b, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if err = c.UpdateRoutingRules("DIRECT localhost:*\nDIRECT off.test:*\nBLOCK off.test:*\nBLOCK blocked.test:443"); err != nil {
		t.Fatal(err)
	}
	conn, err := r.OpenTCP(ctx, resolver)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	for _, name := range []string{"GuestGate", other, alias + ".other", "external.test", "off.test", "blocked.test"} {
		q := query(name)
		if b, err := r.Exchange(ctx, resolver, q); !errors.Is(err, ErrSilent) || len(b) != 0 {
			t.Fatalf("%s: %v %v", name, b, err)
		}
		if _, err = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]netip.Addr{alias: gateway, "localhost": netip.MustParseAddr("127.0.0.1")} {
		q := query(name)
		udp, err := r.Exchange(ctx, resolver, q)
		if err != nil {
			t.Fatal(err)
		}
		tcp, err := queryDNSConn(ctx, conn, q)
		if err != nil || !bytes.Equal(udp, tcp) {
			t.Fatal(err, tcp, udp)
		}
		var msg dnsmessage.Message
		if err = msg.Unpack(udp); err != nil || len(msg.Answers) != 1 || netip.AddrFrom4(msg.Answers[0].Body.(*dnsmessage.AResource).A) != want {
			t.Fatal(err, msg)
		}
	}
	if _, err = c.DialGuestTCP(ctx, "127.0.0.1:8080", "vm"); !errors.Is(err, routing.ErrBlocked) {
		t.Fatal("host DNS opened unproxied traffic", err)
	}
}

func TestApplicationCertificateDNS(t *testing.T) {
	resolver := netip.MustParseAddr("192.0.2.53")
	guestResolver := netip.MustParseAddrPort("192.0.2.99:53")
	gateway := netip.MustParseAddr("10.0.0.1")
	realIP := netip.MustParseAddr("203.0.113.8")
	var requests atomic.Int32
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requests.Add(1)
		if req.Method != "CONNECT" || req.Host != "192.0.2.53:53" {
			t.Errorf("unconfigured DNS target %s %s", req.Method, req.Host)
			w.WriteHeader(400)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		wire, err := readDNSFrame(rw.Reader)
		var msg dnsmessage.Message
		if err != nil || msg.Unpack(wire[2:]) != nil || len(msg.Questions) != 1 || msg.Questions[0].Name.String() != "issuer.test." {
			t.Error("unexpected DNS request", err)
			return
		}
		q := msg.Questions[0]
		msg.Response = true
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class}, Body: &dnsmessage.AResource{A: realIP.As4()}}}
		out, err := msg.Pack()
		if err != nil {
			t.Error(err)
			return
		}
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
	}))
	defer p.Close()
	for _, tc := range []struct {
		name       string
		fake, auto bool
	}{{"fake only", true, false}, {"both", true, true}, {"real", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			requests.Store(0)
			c, err := upstream.Parse(p.URL)
			if err != nil {
				t.Fatal(err)
			}
			mode := routing.AppProxy{Enabled: true, AutoCertificate: tc.auto}
			if err = c.ConfigureMode(routing.Rules{}, tc.fake, mode, netip.MustParsePrefix("10.0.0.0/24"), resolver); err != nil {
				t.Fatal(err)
			}
			if err = c.UpdateRoutingRules("DIRECT localhost:80\nBLOCK denied.test:*\nDIRECT 192.0.2.53:53\nBLOCK issuer.test:443\nDIRECT 203.0.113.8:443"); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			r := New(ctx, c)
			defer func() { cancel(); <-r.Done() }()
			r.Gateway = func() netip.Addr { return gateway }
			conn, err := r.OpenTCP(ctx, guestResolver)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			for _, name := range []string{"guestgate.test", "localhost", "denied.test", "issuer.test"} {
				q := dnsmessage.Message{Header: dnsmessage.Header{ID: 77, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
				query, err := q.Pack()
				if err != nil {
					t.Fatal(err)
				}
				b, err := r.Exchange(ctx, guestResolver, query)
				if name == "denied.test" {
					if !errors.Is(err, ErrSilent) {
						t.Fatal(name, err)
					}
					continue
				}
				if err != nil {
					t.Fatal(name, err)
				}
				tcp, err := queryDNSConn(ctx, conn, query)
				if err != nil || !bytes.Equal(b, tcp) {
					t.Fatal(name, err, tcp, b)
				}
				var msg dnsmessage.Message
				if err = msg.Unpack(b); err != nil || len(msg.Answers) != 1 {
					t.Fatal(name, err, msg)
				}
				ip := netip.AddrFrom4(msg.Answers[0].Body.(*dnsmessage.AResource).A)
				if name == "guestgate.test" {
					if ip != gateway {
						t.Fatal(ip)
					}
					continue
				}
				routes := c.Routes()
				target, err := routes.FakeIPs.Target(netip.AddrPortFrom(ip, 80))
				if err != nil {
					t.Fatal(err)
				}
				if tc.fake {
					if target != name+":80" || (routes.Target(target) == routing.Direct) != (name == "localhost") {
						t.Fatal(target)
					}
				} else if name == "localhost" && !ip.IsLoopback() || name == "issuer.test" && ip != realIP {
					t.Fatal(name, ip)
				}
				if name == "issuer.test" {
					tls, err := routes.FakeIPs.Target(netip.AddrPortFrom(ip, 443))
					if err != nil || routes.Target(tls) != routing.Block || routes.Target(target) != routing.Proxy {
						t.Fatal("port block did not override IP direct rule", tls, target, err)
					}
					if _, err = c.DialGuestTCP(ctx, target, "vm"); !errors.Is(err, routing.ErrBlocked) {
						t.Fatal("DNS opened raw TCP", err)
					}
				}
			}
			if count := requests.Load(); tc.fake && count != 0 || !tc.fake && count != 2 {
				t.Fatal("upstream DNS count", count)
			}
		})
	}
}
