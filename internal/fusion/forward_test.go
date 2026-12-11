package fusion

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"guestgate/internal/routing"
	"guestgate/internal/upstream"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Send the same guest UDP tuple through both generations. The first DNS flow
// is still waiting for another datagram when the live switch closes it.
func TestSwitchPreservesGuestDNS(t *testing.T) {
	dns := netip.MustParseAddr("192.0.2.53")
	client, err := upstream.Parse("http://127.0.0.1:1080")
	if err != nil {
		t.Fatal(err)
	}
	if err = client.ConfigureRouting(routing.Rules{}, false, netip.MustParsePrefix("10.10.0.0/24"), dns); err != nil {
		t.Fatal(err)
	}
	packets := make(chan []byte, 8)
	old, err := newForwarding(t.Context(), client, netip.MustParseAddr("10.10.0.2"), func(p []byte, _ uint16) error {
		packets <- slices.Clone(p)
		return nil
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	var reply LiveEvent
	route := liveRoute{f: old, emit: func(e LiveEvent) { reply = e }}
	defer func() { route.f.close(false) }()
	onError := func() { t.Error("failed to send guest packet") }
	old.transmit(onError)

	query := func() netip.Addr {
		t.Helper()
		request := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 20, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("fusion.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		}
		payload, err := request.Pack()
		if err != nil {
			t.Fatal(err)
		}
		p := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+len(payload))
		ip := header.IPv4(p)
		ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(p)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber), SrcAddr: tcpip.AddrFrom4([4]byte{10, 10, 0, 10}), DstAddr: tcpip.AddrFrom4(dns.As4())})
		ip.SetChecksum(^ip.CalculateChecksum())
		udp := header.UDP(ip.Payload())
		udp.Encode(&header.UDPFields{SrcPort: 53001, DstPort: 53, Length: uint16(len(udp))})
		copy(udp.Payload(), payload)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		route.f.link.InjectInbound(header.IPv4ProtocolNumber, pkt)
		pkt.DecRef()
		select {
		case wire := <-packets:
			ip := header.IPv4(wire)
			if !ip.IsValid(len(wire)) || ip.TransportProtocol() != header.UDPProtocolNumber {
				t.Fatalf("unexpected guest packet %x", wire)
			}
			answer := header.UDP(ip.Payload())
			if answer.SourcePort() != 53 || answer.DestinationPort() != 53001 {
				t.Fatalf("unexpected guest UDP tuple %v", answer)
			}
			var response dnsmessage.Message
			if err := response.Unpack(answer.Payload()); err != nil || response.ID != request.ID || len(response.Answers) != 1 {
				t.Fatalf("unexpected DNS response %+v, %v", response, err)
			}
			record, ok := response.Answers[0].Body.(*dnsmessage.AResource)
			if !ok {
				t.Fatalf("unexpected DNS answer %+v", response.Answers[0])
			}
			return netip.AddrFrom4(record.A)
		case <-time.After(3 * time.Second):
			t.Fatal("no UDP DNS response from guest gateway")
			return netip.Addr{}
		}
	}

	update := func(raw string, valid bool) {
		t.Helper()
		err := route.command(t.Context(), Command{ID: 3, Action: "routing-rules", RouteRules: raw}, dns, onError)
		if err != nil || (reply.Error == "") != valid || route.f != old {
			t.Fatalf("live update: %+v, %v", reply, err)
		}
	}
	update("BLOCK fusion.example:8443", true)
	mapped := query()
	update("BLOCK fusion.example:443", true)
	update("invalid", false)
	if got := query(); got != mapped {
		t.Fatalf("changed cached address after edit: %s", got)
	}
	if _, err := old.DialTCP(t.Context(), netip.AddrPort{}, netip.AddrPortFrom(mapped, 443)); err != routing.ErrBlocked {
		t.Fatal("cached address escaped block", err)
	}
	update("", true)
	peer := netip.AddrPortFrom(mapped, 443)
	if target, err := client.Routes().FakeIPs.Target(peer); err != nil || target != "fusion.example:443" || client.Routes().Rules.Target(target, false) != routing.Proxy {
		t.Fatal("clearing rules lost cached mapping", target, err)
	}
	if client.Routes().FakeIPs.Contains(netip.MustParseAddr("198.18.0.0")) {
		t.Fatal("clearing rules reserved an unused pool address")
	}
	update("BLOCK fusion.example:443", true)
	if !client.Routes().FakeIPs.Contains(mapped) {
		t.Fatalf("unexpected FakeIP for guest query: %s", mapped)
	}
	if err := route.command(t.Context(), Command{ID: 1, Action: "switch", Proxy: "ftp://127.0.0.1:1080"}, dns, onError); err != nil || reply.Error == "" || route.f != old {
		t.Fatalf("invalid route replaced the live route: reply=%+v err=%v", reply, err)
	}
	if err := route.command(t.Context(), Command{ID: 2, Action: "switch", Proxy: "socks5://127.0.0.1:1081"}, dns, onError); err != nil || reply.Error != "" || route.f == old {
		t.Fatalf("could not switch upstream: reply=%+v err=%v", reply, err)
	}
	select {
	case <-old.dns.Done():
	default:
		t.Fatal("previous DNS relay survived the switch")
	}
	if target, err := route.f.client.Routes().FakeIPs.Target(netip.AddrPortFrom(mapped, 443)); err != nil || target != "fusion.example:443" {
		t.Fatalf("lost live FakeIP mapping: %q %v", target, err)
	}
	if got := query(); got != mapped {
		t.Fatalf("new route answered %s for %s", got, mapped)
	}
	if _, err := route.f.DialTCP(t.Context(), netip.AddrPort{}, netip.AddrPortFrom(mapped, 443)); err != routing.ErrBlocked {
		t.Fatalf("lost domain block after switching upstream: %v", err)
	}
}
