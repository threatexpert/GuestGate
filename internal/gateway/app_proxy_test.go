package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay/socks5"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

	"guestgate/internal/routing"
	"guestgate/internal/upstream"
)

// Use real guest TCP and UDP stacks so an association has to pass through
// gateway dispatch in both directions, including its dynamic return port.
func TestGuestAppProxyUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	g := &gateway{link: channel.New(64, 1500, ""), ip: netip.MustParseAddr("192.0.2.77"), activity: new(activityBatch)}
	proxy, echo := dnsListener(t), testUDPRelay(t)
	client, err := upstream.Parse(proxy.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err = client.ConfigureMode(routing.Rules{}, false, routing.AppProxy{Enabled: true, Address: "Office:4444"}, netip.MustParsePrefix("192.0.2.0/24"), g.ip); err != nil {
		t.Fatal(err)
	}
	_, stop, err := g.startStack(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	guest := virtualGuest(t, ctx, g)
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(g.ip.As4()), Port: 4444}
	c, err := gonet.DialContextTCP(ctx, guest, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	writeDNSBytes(t, c, []byte{5, 1, 0})
	if b := readDNSBytes(t, c, 2); !bytes.Equal(b, []byte{5, 0}) {
		t.Fatal(b)
	}
	writeDNSBytes(t, c, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	upstreamControl := acceptDNSControl(t, proxy, 0)
	expectDNSCommand(t, upstreamControl, 3, "0.0.0.0:0")
	dnsReplyCode(t, upstreamControl, 0, echo.LocalAddr().(*net.UDPAddr).Port)
	reply := readDNSBytes(t, c, 10)
	if reply[1] != 0 || !bytes.Equal(reply[4:8], g.ip.AsSlice()) {
		t.Fatal(reply)
	}
	addr.Port = binary.BigEndian.Uint16(reply[8:])
	data, err := gonet.DialUDP(guest, nil, &addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	data.SetDeadline(time.Now().Add(3 * time.Second))
	target := "data.example:1234"
	frame, err := socks5.EncodeUDPPacket(socks5.ParseAddrString(target), []byte("test datagram"))
	if err != nil {
		t.Fatal(err)
	}
	writeDNSBytes(t, data, frame)
	var buf [1024]byte
	echo.SetDeadline(time.Now().Add(3 * time.Second))
	n, from, err := echo.ReadFromUDP(buf[:])
	if err != nil || !bytes.Equal(buf[:n], frame) {
		t.Fatal(err, buf[:n])
	}
	if _, err = echo.WriteToUDP(frame, from); err != nil {
		t.Fatal(err)
	}
	if got := readDNSBytes(t, data, len(frame)); !bytes.Equal(got, frame) {
		t.Fatal(got)
	}
	c.Close()
	if n, err := upstreamControl.Read(buf[:]); n != 0 || err == nil {
		t.Fatal("control still open")
	}
}
