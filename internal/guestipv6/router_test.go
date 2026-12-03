package guestipv6

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func packet(src, dst tcpip.Address, proto tcpip.TransportProtocolNumber, body []byte) []byte {
	ip := header.IPv6(make([]byte, header.IPv6MinimumSize+len(body)))
	ip.Encode(&header.IPv6Fields{
		SrcAddr: src, DstAddr: dst, HopLimit: 255, TransportProtocol: proto, PayloadLength: uint16(len(body)),
	})
	copy(ip.Payload(), body)
	if proto == header.ICMPv6ProtocolNumber {
		msg := header.ICMPv6(ip.Payload())
		msg.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{Header: msg, Src: src, Dst: dst}))
	}
	return ip
}

func TestActivationAnnouncesOnlyAfterProbe(t *testing.T) {
	var frames [][]byte
	mac := net.HardwareAddr{2, 1, 2, 3, 4, 5}
	router := New("vm-a", func() net.HardwareAddr { return mac }, func(packet []byte) error {
		frames = append(frames, packet)
		return nil
	})
	guest := tcpip.AddrFrom16(netip.MustParseAddr("fe80::200").As16())
	rs := make(header.ICMPv6, header.ICMPv6MinimumSize)
	rs.SetType(header.ICMPv6RouterSolicit)
	pkt := packet(guest, header.IPv6AllRoutersLinkLocalMulticastAddress, header.ICMPv6ProtocolNumber, rs)
	if data, err := router.Receive(pkt, false); err != nil || data != nil || len(frames) != 0 {
		t.Fatal("advertised or forwarded while disabled", err)
	}
	if err := router.SetActive(true); err != nil || len(frames) != 1 {
		t.Fatal("activation did not send an RA", err)
	}
	ip := header.IPv6(frames[0])
	msg := header.ICMPv6(ip.Payload())
	if ip.HopLimit() != 255 || ip.DestinationAddress() != guest || ip.SourceAddress() != router.local ||
		msg.Type() != header.ICMPv6RouterAdvert ||
		msg.Checksum() != header.ICMPv6Checksum(header.ICMPv6ChecksumParams{Header: msg, Src: router.local, Dst: guest}) {
		t.Fatal("invalid targeted RA")
	}
	ra := header.NDPRouterAdvert(msg.MessageBody())
	if ra.RouterLifetime() != routerLifetime*time.Second {
		t.Fatal("missing default route lifetime")
	}
	iter, err := ra.Options().Iter(true)
	if err != nil {
		t.Fatal(err)
	}
	option, done, err := iter.Next()
	if address, ok := option.(header.NDPSourceLinkLayerAddressOption); done || err != nil || !ok || !bytes.Equal([]byte(address), mac) {
		t.Fatal("missing gateway MAC", option, err)
	}
	option, done, err = iter.Next()
	prefix, ok := option.(header.NDPPrefixInformation)
	if done || err != nil || !ok || prefix.OnLinkFlag() || !prefix.AutonomousAddressConfigurationFlag() ||
		prefix.PrefixLength() != 64 || netip.AddrFrom16(prefix.Prefix().As16()) != router.prefix.Addr() {
		t.Fatal("missing autonomous prefix", option, err)
	}
	if err := router.Refresh(router.nextRA); err != nil || len(frames) != 2 {
		t.Fatal("advertisement was not renewed", err)
	}
	if err := router.SetActive(false); err != nil || len(frames) != 3 {
		t.Fatal("route was not withdrawn", err)
	}
	ra = header.NDPRouterAdvert(header.ICMPv6(header.IPv6(frames[2]).Payload()).MessageBody())
	if ra.RouterLifetime() != 0 {
		t.Fatal("withdrawal left a default route")
	}
}

func TestNeighborDiscoveryAndForwardingScope(t *testing.T) {
	var reply []byte
	router := New("selected", func() net.HardwareAddr { return net.HardwareAddr{2, 1, 2, 3, 4, 5} }, func(packet []byte) error {
		reply = packet
		return nil
	})
	if err := router.SetActive(true); err != nil {
		t.Fatal(err)
	}
	src := router.prefix.Addr().As16()
	src[15] = 1
	guest := tcpip.AddrFrom16(src)
	ns := make(header.ICMPv6, header.ICMPv6NeighborSolicitMinimumSize)
	ns.SetType(header.ICMPv6NeighborSolicit)
	header.NDPNeighborSolicit(ns.MessageBody()).SetTargetAddress(router.local)
	search := packet(guest, header.SolicitedNodeAddr(router.local), header.ICMPv6ProtocolNumber, ns)
	if data, err := router.Receive(search, false); err != nil || data != nil {
		t.Fatal("NDP should stay on the guest link", err)
	}
	ip := header.IPv6(reply)
	na := header.ICMPv6(ip.Payload())
	advert := header.NDPNeighborAdvert(na.MessageBody())
	if na.Type() != header.ICMPv6NeighborAdvert || ip.DestinationAddress() != guest ||
		advert.TargetAddress() != router.local || !advert.SolicitedFlag() || !advert.RouterFlag() {
		t.Fatal("invalid neighbor advertisement")
	}
	destination := tcpip.AddrFrom16(netip.MustParseAddr("2001:db8::123").As16())
	datagram := packet(guest, destination, header.UDPProtocolNumber, make([]byte, 8))
	if data, err := router.Receive(datagram, false); err != nil || data != nil {
		t.Fatal("accepted a frame addressed to another MAC")
	}
	if data, err := router.Receive(datagram, true); err != nil || !bytes.Equal(data, datagram) {
		t.Fatal("dropped an admitted IPv6 packet")
	}
	foreign := packet(destination, guest, header.UDPProtocolNumber, make([]byte, 8))
	if data, err := router.Receive(foreign, true); err != nil || data != nil {
		t.Fatal("accepted a source outside the selected VM's prefix")
	}
}
