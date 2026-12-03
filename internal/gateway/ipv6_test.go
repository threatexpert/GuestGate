package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"guestgate/internal/guestipv6"
	"guestgate/internal/upstream"

	"github.com/threatexpert/flowrelay/socks5"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
)

type ipv6TestWire struct {
	*testWire
	advertisement chan []byte
}

func (w *ipv6TestWire) WriteFrame(frame []byte) error {
	if len(frame) > 14+header.IPv6MinimumSize && binary.BigEndian.Uint16(frame[12:]) == guestipv6.EtherType {
		ip := header.IPv6(frame[14:])
		if ip.TransportProtocol() == header.ICMPv6ProtocolNumber && header.ICMPv6(ip.Payload()).Type() == header.ICMPv6RouterAdvert {
			w.advertisement <- bytes.Clone(frame)
		}
	}
	return w.testWire.WriteFrame(frame)
}

func TestActivateGuestIPv6WithoutReplacingIPv4Flow(t *testing.T) {
	wire := &ipv6TestWire{testWire: &testWire{out: make(chan []byte, 32)}, advertisement: make(chan []byte, 1)}
	ip := netip.MustParseAddr("192.0.2.2")
	g := &gateway{activity: new(activityBatch), guest: net.HardwareAddr{0, 12, 41, 0, 0, 1}, ip: ip, mac: gatewayMAC(ip), hub: &networkHub{port: wire}}
	g.ipv6 = guestipv6.New("selected VM", func() net.HardwareAddr { return g.mac }, func(packet []byte) error {
		return g.ethernet(packet, guestipv6.EtherType)
	})
	proxy := dnsListener(t)
	client, err := upstream.Parse(proxy.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	route, err := g.newForwarding(t.Context(), client)
	if err != nil {
		t.Fatal(err)
	}
	g.link = route.link
	route.transmit(g)
	defer route.close()
	guest, closeWire := connectGuestWire(t, g, wire.testWire)
	defer closeWire()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	type dialResult struct {
		net.Conn
		err error
	}
	connect := func(target netip.Addr, protocol tcpip.NetworkProtocolNumber) (net.Conn, net.Conn) {
		t.Helper()
		connected := make(chan dialResult, 1)
		go func() {
			conn, err := gonet.DialContextTCP(ctx, guest, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(target.AsSlice()), Port: 443}, protocol)
			connected <- dialResult{conn, err}
		}()
		remote := acceptDNSControl(t, proxy, 0)
		expectDNSCommand(t, remote, 1, netip.AddrPortFrom(target, 443).String())
		dnsReplyCode(t, remote, 0, 1080)
		select {
		case dial := <-connected:
			if dial.err != nil {
				t.Fatal(dial.err)
			}
			t.Cleanup(func() { dial.Close() })
			dial.SetDeadline(time.Now().Add(3 * time.Second))
			return dial.Conn, remote
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return nil, nil
		}
	}
	roundTrip := func(guest, remote net.Conn) {
		t.Helper()
		writeDNSBytes(t, guest, []byte("guest"))
		if string(readDNSBytes(t, remote, 5)) != "guest" {
			t.Fatal("guest bytes were not relayed")
		}
		writeDNSBytes(t, remote, []byte("proxy"))
		if string(readDNSBytes(t, guest, 5)) != "proxy" {
			t.Fatal("proxy reply did not reach guest")
		}
	}
	v4, upstream4 := connect(netip.MustParseAddr("198.51.100.40"), ipv4.ProtocolNumber)
	roundTrip(v4, upstream4)

	// Keep the IPv4 stream open while enabling the same gateway's IPv6 route.
	select {
	case <-wire.advertisement:
		t.Fatal("advertised IPv6 before activation")
	default:
	}
	if err := g.ipv6.SetActive(true); err != nil {
		t.Fatal(err)
	}
	var raFrame []byte
	select {
	case raFrame = <-wire.advertisement:
	case <-ctx.Done():
		t.Fatal("no IPv6 route announcement after activation")
	}
	if !bytes.Equal(raFrame[:6], g.guest) || binary.BigEndian.Uint16(raFrame[12:]) != guestipv6.EtherType {
		t.Fatal("IPv6 route announcement was not scoped to the selected VM")
	}
	ra := header.NDPRouterAdvert(header.ICMPv6(header.IPv6(raFrame[14:]).Payload()).MessageBody())
	options, err := ra.Options().Iter(true)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = options.Next() // Gateway MAC.
	opt, _, err := options.Next()
	prefix, ok := opt.(header.NDPPrefixInformation)
	if err != nil || !ok || ra.RouterLifetime() == 0 {
		t.Fatal("missing address prefix or default route", err)
	}
	subnet := netip.PrefixFrom(netip.AddrFrom16(prefix.Prefix().As16()), 64)
	for {
		configured := false
		for _, address := range guest.AllAddresses()[1] {
			ip, ok := netip.AddrFromSlice(address.AddressWithPrefix.Address.AsSlice())
			configured = configured || ok && subnet.Contains(ip)
		}
		if configured {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("guest did not autoconfigure an address from the router advertisement")
		case <-time.After(10 * time.Millisecond):
		}
	}
	// gVisor reports default routers to its integrator, which installs routes.
	// The advertisement above already verifies the default router lifetime.
	guest.SetRouteTable(append(guest.GetRouteTable(), tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1}))

	roundTrip(v4, upstream4)
	target := netip.MustParseAddr("2001:db8::44")
	v6, upstream6 := connect(target, ipv6.ProtocolNumber)
	roundTrip(v6, upstream6)

	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	relay.SetDeadline(time.Now().Add(3 * time.Second))
	targetUDP := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom16(target.As16()), Port: 123}
	datagrams, err := gonet.DialUDP(guest, nil, &targetUDP, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer datagrams.Close()
	datagrams.SetDeadline(time.Now().Add(3 * time.Second))
	writeDNSBytes(t, datagrams, []byte("udp"))
	association := acceptDNSControl(t, proxy, 0)
	expectDNSCommand(t, association, 3, "0.0.0.0:0")
	dnsReplyCode(t, association, 0, relay.LocalAddr().(*net.UDPAddr).Port)
	buf := make([]byte, 128)
	n, source, err := relay.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	destination, payload, err := socks5.DecodeUDPPacket(buf[:n])
	if err != nil || destination.String() != "[2001:db8::44]:123" || string(payload) != "udp" {
		t.Fatal("incorrect IPv6 UDP destination or data", destination, err)
	}
	if _, err := relay.WriteToUDP(buf[:n], source); err != nil {
		t.Fatal(err)
	}
	if string(readDNSBytes(t, datagrams, 3)) != "udp" {
		t.Fatal("IPv6 UDP reply did not reach guest")
	}
}
