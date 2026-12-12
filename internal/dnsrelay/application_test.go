package dnsrelay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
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
	if err = c.ConfigureMode(routing.Rules{}, true, mode, netip.MustParsePrefix("10.0.0.0/24"), resolver.Addr()); err != nil {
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
