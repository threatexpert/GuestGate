package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/transport/socks5"
	"golang.org/x/net/dns/dnsmessage"
	"guestgate/internal/fakeip"
	"guestgate/internal/upstream"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// The only listening sockets are the upstream fixture. It never dials a target.
func TestFakeIPGuestForwarding(t *testing.T) {
	server := dnsListener(t)
	c, err := upstream.Parse(server.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.FakeIPs, err = fakeip.New(true, netip.MustParsePrefix("192.168.7.0/24"), netip.MustParseAddr("9.9.9.9"))
	if err != nil {
		t.Fatal(err)
	}
	gw := netip.MustParseAddr("192.168.7.2")
	g := &gateway{ip: gw, mac: gatewayMAC(gw), guest: net.HardwareAddr{0, 12, 41, 0, 0, 1}, link: channel.New(64, 1500, "")}
	h, stop, err := g.startStack(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	query := guestDNSQuery(t, g, "9.9.9.9", 41010, 'x')
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	readPacket := func() header.IPv4 {
		t.Helper()
		packet := g.link.ReadContext(ctx)
		if packet == nil {
			t.Fatal("missing guest packet")
		}
		defer packet.DecRef()
		b := packet.ToBuffer()
		defer b.Release()
		return header.IPv4(bytes.Clone(b.Flatten()))
	}
	ip := readPacket()
	var msg dnsmessage.Message
	if err := msg.Unpack(ip.Payload()[8:]); err != nil || len(msg.Answers) != 1 {
		t.Fatal(msg, err)
	}
	synthetic := msg.Answers[0].Body.(*dnsmessage.AResource).A
	peer := netip.AddrFrom4(synthetic)
	if !c.FakeIPs.Contains(peer) {
		t.Fatal(peer)
	}
	// TCP DNS gives the same mapping without opening an upstream tunnel.
	id := stack.TransportEndpointID{LocalAddress: tcpip.AddrFrom4([4]byte{9, 9, 9, 9}), LocalPort: 53, RemoteAddress: tcpip.AddrFrom4([4]byte{192, 168, 7, 101}), RemotePort: 41011}
	stream, err := h.DialTCP(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(time.Now().Add(3 * time.Second))
	writeDNSBytes(t, stream, append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...))
	size := binary.BigEndian.Uint16(readDNSBytes(t, stream, 2))
	reply := readDNSBytes(t, stream, int(size))
	if !bytes.Equal(reply, ip.Payload()[8:]) {
		t.Fatal("TCP DNS differs")
	}

	// Real-DNS records on the same TCP stream go to the requested resolver.
	txt := bytes.Clone(query)
	binary.BigEndian.PutUint16(txt[len(txt)-4:], uint16(dnsmessage.TypeTXT))
	writeDNSBytes(t, stream, append(binary.BigEndian.AppendUint16(nil, uint16(len(txt))), txt...))
	resolver := acceptDNSControl(t, server, 0)
	answerTCPDNS(t, resolver, netip.MustParseAddrPort("9.9.9.9:53"), txt)
	txt[2] |= 0x80
	realReply := readDNSBytes(t, stream, 2+len(txt))
	if !bytes.Equal(realReply[2:], txt) {
		t.Fatal("lost resolver response")
	}
	writeDNSBytes(t, resolver, realReply)
	if !bytes.Equal(readDNSBytes(t, stream, len(realReply)), realReply) {
		t.Fatal("lost second DNS frame")
	}
	stream.Close()

	id.LocalAddress = tcpip.AddrFrom4(synthetic)
	id.LocalPort = 443
	done := make(chan error, 1)
	go func() {
		conn, err := h.DialTCP(ctx, id)
		if err == nil {
			conn.Close()
		}
		done <- err
	}()
	tcp := acceptDNSControl(t, server, 0)
	expectDNSCommand(t, tcp, 1, "x:443")
	dnsReplyCode(t, tcp, 0, 443)
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	relay := testUDPRelay(t)
	data := []byte("guest datagram")
	guestDatagram(t, g, peer.String(), 41012, 443, data)
	control := acceptDNSControl(t, server, 0)
	expectDNSCommand(t, control, 3, "0.0.0.0:0")
	dnsReplyCode(t, control, 0, relay.LocalAddr().(*net.UDPAddr).Port)
	var frame [1024]byte
	relay.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, from, err := relay.ReadFromUDP(frame[:])
	if err != nil {
		t.Fatal(err)
	}
	dst, payload, err := socks5.DecodeUDPPacket(frame[:n])
	if err != nil || dst.String() != "x:443" || !bytes.Equal(payload, data) {
		t.Fatal(dst, payload, err)
	}
	answer, err := socks5.EncodeUDPPacket(socks5.ParseAddrString("10.20.30.40:443"), data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = relay.WriteToUDP(answer, from); err != nil {
		t.Fatal(err)
	}
	ip = readPacket()
	if ip.SourceAddress().String() != peer.String() || !bytes.Equal(ip.Payload()[8:], data) {
		t.Fatal("wrong UDP reply", ip)
	}
}
