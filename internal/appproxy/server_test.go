package appproxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay/socks5"
	"guestgate/internal/routing"
	"guestgate/internal/upstream"
)

var guestIP = netip.MustParseAddrPort("10.0.0.17:43579")
var gateway = netip.MustParseAddr("10.0.0.1")

func newServer(t *testing.T, proxy, rules string) *Server {
	t.Helper()
	c, err := upstream.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	r, err := routing.Parse(rules)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.ConfigureMode(r, true, routing.AppProxy{Enabled: true}, netip.MustParsePrefix("10.0.0.0/24"), gateway); err != nil {
		t.Fatal(err)
	}
	return &Server{Client: c}
}

func open(t *testing.T, s *Server) net.Conn {
	t.Helper()
	c, guest := net.Pipe()
	ctx := t.Context()
	go func() {
		defer guest.Close()
		s.Endpoint(guestIP, netip.AddrPortFrom(gateway, s.Client.Routes().AppPort)).Serve(ctx, guest)
	}()
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(4 * time.Second))
	return c
}

func readBytes(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatal(err)
	}
	return buf
}

func handshake(t *testing.T, c net.Conn, cmd byte, target string) []byte {
	t.Helper()
	c.Write([]byte{5, 1, 0})
	if got := readBytes(t, c, 2); !bytes.Equal(got, []byte{5, 0}) {
		t.Fatal(got)
	}
	c.Write(append([]byte{5, cmd, 0}, socks5.ParseAddrString(target)...))
	return readBytes(t, c, 10)
}

func TestHTTPAndSOCKSForwardDomain(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "CONNECT" || req.Host != "upstream.test:443" {
			t.Errorf("unexpected target %s %s", req.Method, req.Host)
			w.WriteHeader(400)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		io.Copy(c, c)
	}))
	defer proxy.Close()
	s := newServer(t, proxy.URL, "BLOCK blocked.test:*")
	c := open(t, s)
	io.WriteString(c, "CONNECT upstream.test:443 HTTP/1.1\r\nHost: upstream.test:443\r\n\r\nhello")
	const want = "HTTP/1.1 200 Connection Established\r\n\r\nhello"
	if got := string(readBytes(t, c, len(want))); got != want {
		t.Fatalf("%q", got)
	}
	c = open(t, s)
	if r := handshake(t, c, 1, "upstream.test:443"); r[1] != 0 {
		t.Fatal(r)
	}
	io.WriteString(c, "world")
	if got := string(readBytes(t, c, 5)); got != "world" {
		t.Fatal(got)
	}
	if r := handshake(t, open(t, s), 1, "blocked.test:443"); r[1] != 2 {
		t.Fatal(r)
	}
	if r := handshake(t, open(t, s), 3, "0.0.0.0:0"); r[1] != 7 {
		t.Fatal("HTTP upstream accepted UDP", r)
	}
}

func TestHTTPDirect(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != "/a?x=1" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Remove") != "" {
			t.Errorf("bad request %q %v", r.RequestURI, r.Header)
		}
		io.WriteString(w, "ok")
	}))
	defer origin.Close()
	s := newServer(t, "http://127.0.0.1:1", "DIRECT localhost:*")
	c := open(t, s)
	_, port, _ := net.SplitHostPort(origin.Listener.Addr().String())
	addr := "localhost:" + port
	io.WriteString(c, "GET http://"+addr+"/a?x=1 HTTP/1.1\r\nHost: "+addr+"\r\nProxy-Authorization: Basic abc\r\nConnection: X-Remove\r\nX-Remove: yes\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || string(b) != "ok" || resp.StatusCode != 200 {
		t.Fatal(resp.Status, string(b), err)
	}
}

func TestUDPAssociation(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	echo := func() *net.UDPConn {
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sock.Close() })
		go func() {
			var b [2048]byte
			for {
				n, addr, err := sock.ReadFromUDP(b[:])
				if err != nil {
					return
				}
				sock.WriteToUDP(b[:n], addr)
			}
		}()
		return sock
	}
	relay, direct := echo(), echo()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ctrl, err := listener.Accept()
		if err != nil {
			return
		}
		defer ctrl.Close()
		var hdr [10]byte
		if _, err = io.ReadFull(ctrl, hdr[:3]); err != nil || hdr[0] != 5 {
			return
		}
		ctrl.Write([]byte{5, 0})
		if _, err = io.ReadFull(ctrl, hdr[:]); err != nil || hdr[1] != 3 {
			return
		}
		replySOCKS(ctrl, 0, socks5.ParseAddr(relay.LocalAddr()))
		io.Copy(io.Discard, ctrl)
	}()
	s := newServer(t, listener.Addr().String(), "BLOCK bad.test:*\nDIRECT "+direct.LocalAddr().String())
	c := open(t, s)
	bound := handshake(t, c, 3, "0.0.0.0:0")
	port := binary.BigEndian.Uint16(bound[8:])
	if bound[1] != 0 || port < 49152 || !bytes.Equal(bound[4:8], gateway.AsSlice()) {
		t.Fatal(bound)
	}
	front, back := net.Pipe()
	defer front.Close()
	defer back.Close()
	front.SetDeadline(time.Now().Add(4 * time.Second))
	s.ServeUDP(back, netip.MustParseAddrPort("10.0.0.18:1234"), port)
	go s.ServeUDP(back, guestIP, port)
	for _, target := range []string{"bad.test:53", "dns.test:53", direct.LocalAddr().String()} {
		frame, err := socks5.EncodeUDPPacket(socks5.ParseAddrString(target), []byte("request"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = front.Write(frame); err != nil {
			t.Fatal(err)
		}
		if target == "bad.test:53" {
			continue
		}
		if got := readBytes(t, front, len(frame)); !bytes.Equal(got, frame) {
			t.Fatal(got)
		}
	}
	c.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream control still open")
	}
	if _, err = front.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("guest flow not closed", err)
	}
}
