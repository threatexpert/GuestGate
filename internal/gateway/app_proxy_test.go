package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay/socks5"
	"golang.org/x/net/dns/dnsmessage"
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

func TestCertificateGuestStack(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	g := &gateway{link: channel.New(64, 1500, ""), ip: netip.MustParseAddr("192.0.2.77"), activity: new(activityBatch)}
	proxy := dnsListener(t)
	client, err := upstream.Parse(proxy.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	mode := routing.AppProxy{Enabled: true, AutoCertificate: true}
	if err = client.ConfigureMode(routing.Rules{}, true, mode, netip.MustParsePrefix("192.0.2.0/24"), g.ip); err != nil {
		t.Fatal(err)
	}
	h, stop, err := g.startStack(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	guest := virtualGuest(t, ctx, g)
	q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("issuer.test."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	reply, err := h.dns.Exchange(ctx, netip.MustParseAddrPort("192.0.2.53:53"), wire)
	if err != nil || q.Unpack(reply) != nil || len(q.Answers) != 1 {
		t.Fatal(err, q)
	}
	ip := q.Answers[0].Body.(*dnsmessage.AResource).A
	for _, path := range []string{"/index.html", "/example.crl"} {
		dest := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ip), Port: 80}
		c, err := gonet.DialContextTCP(ctx, guest, dest, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		writeDNSBytes(t, c, []byte("GET "+path+" HTTP/1.1\r\nHost: issuer.test\r\nUser-Agent: Microsoft-CryptoAPI/12.0\r\n\r\n"))
		want := 403
		if path == "/example.crl" {
			tunnel := acceptDNSControl(t, proxy, 0)
			expectDNSCommand(t, tunnel, 1, "issuer.test:80")
			dnsReplyCode(t, tunnel, 0, 80)
			req, err := http.ReadRequest(bufio.NewReader(tunnel))
			if err != nil || req.Host != "issuer.test" || req.RequestURI != path {
				t.Fatal(req, err)
			}
			writeDNSBytes(t, tunnel, []byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nhtml"))
			want = 502
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode != want {
			t.Fatal(path, resp, err)
		}
		resp.Body.Close()
	}
}
