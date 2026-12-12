// Package appproxy serves a per-VM HTTP and SOCKS5 endpoint on the virtual gateway.
package appproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/threatexpert/flowrelay"
	"github.com/threatexpert/flowrelay/socks5"
	"guestgate/internal/routing"
	"guestgate/internal/upstream"
)

type Server struct {
	Client           *upstream.Client
	Relay            func(context.Context, net.Conn, net.Conn, string) error
	CertificateLog   func(string)
	certificateFlows atomic.Int32
	mu               sync.Mutex
	sessions         map[uint16]*association
}

// FlowRelay requests a net.Conn before it completes the guest handshake.
// This endpoint owns no host socket. Serve runs on the established guest
// stream so FINs, cancellation and session shutdown have a single owner.
type Endpoint struct {
	server            *Server
	src, dst          netip.AddrPort
	certificateTarget string
}

func (s *Server) Endpoint(src, dst netip.AddrPort) *Endpoint {
	return &Endpoint{server: s, src: src, dst: dst}
}
func (e *Endpoint) LocalAddr() net.Addr            { return net.TCPAddrFromAddrPort(e.dst) }
func (e *Endpoint) RemoteAddr() net.Addr           { return net.TCPAddrFromAddrPort(e.src) }
func (*Endpoint) Close() error                     { return nil }
func (*Endpoint) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (*Endpoint) Write([]byte) (int, error)        { return 0, net.ErrClosed }
func (*Endpoint) SetDeadline(time.Time) error      { return net.ErrClosed }
func (*Endpoint) SetReadDeadline(time.Time) error  { return net.ErrClosed }
func (*Endpoint) SetWriteDeadline(time.Time) error { return net.ErrClosed }

func (e *Endpoint) Serve(ctx context.Context, guest net.Conn) {
	if e.certificateTarget != "" {
		e.serveCertificate(ctx, guest)
		return
	}
	e.server.serve(ctx, guest, e.src, e.dst.Addr())
}

// Apps can pass a locally resolved synthetic address to HTTP CONNECT or SOCKS.
func (s *Server) resolveTarget(target string) string {
	if peer, err := netip.ParseAddrPort(target); err == nil {
		mapped, err := s.Client.Routes().FakeIPs.Target(peer)
		if err != nil {
			return ""
		}
		return mapped
	}
	return target
}

func (s *Server) serve(ctx context.Context, guest net.Conn, src netip.AddrPort, gateway netip.Addr) {
	guest.SetDeadline(time.Now().Add(30 * time.Second))
	limit := &io.LimitedReader{R: guest, N: 64 << 10}
	reader := bufio.NewReader(limit)
	first, err := reader.Peek(1)
	if err != nil {
		return
	}
	var request *http.Request
	var target string
	socks := first[0] == 5
	if socks {
		cmd, addr, err := negotiate(guest, reader)
		if err != nil {
			return
		}
		if cmd == socks5.CmdUDPAssociate {
			limit.N = 1 << 62
			s.associate(ctx, guest, reader, src.Addr(), gateway, addr)
			return
		}
		if cmd != socks5.CmdConnect {
			replySOCKS(guest, 7, nil)
			return
		}
		target = addr.String()
	} else {
		request, err = http.ReadRequest(reader)
		if err != nil {
			failHTTP(guest, 400)
			return
		}
		target = request.Host
		if request.Method != http.MethodConnect {
			if request.URL.Scheme != "http" || request.URL.Host == "" || request.URL.User != nil {
				failHTTP(guest, 400)
				return
			}
			target = request.URL.Host
			if request.URL.Port() == "" {
				target = net.JoinHostPort(request.URL.Hostname(), "80")
			}
		}
	}
	limit.N = 1 << 62
	target = s.resolveTarget(target)
	if !validTarget(target) {
		if socks {
			replySOCKS(guest, 8, nil)
		} else {
			failHTTP(guest, 400)
		}
		return
	}
	s.Client.Traffic.ProxyTarget(src, netip.AddrPortFrom(gateway, s.Client.Routes().AppPort), 6, target)
	remote, err := s.Client.DialAppTCP(ctx, target, src.String())
	if err != nil {
		blocked := errors.Is(err, routing.ErrBlocked)
		if socks {
			code := byte(5)
			if blocked {
				code = 2
			}
			replySOCKS(guest, code, nil)
		} else if blocked {
			failHTTP(guest, 403)
		} else {
			failHTTP(guest, 502)
		}
		return
	}
	defer remote.Close()
	if tracked, ok := remote.(*upstream.GuestTCP); ok {
		tracked.BindAbort(func() { guest.Close() })
		remote = tracked.Conn
	}
	stop := context.AfterFunc(ctx, func() { remote.Close() })
	defer stop()
	if socks {
		if replySOCKS(guest, 0, nil) != nil {
			return
		}
	} else if request.Method == http.MethodConnect {
		if _, err = io.WriteString(guest, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
	} else {
		// Forward a single absolute-form request, keeping proxy credentials on this hop.
		// Close after the response so a later request cannot reuse the first target.
		if strings.EqualFold(request.Header.Get("Expect"), "100-continue") {
			io.WriteString(guest, "HTTP/1.1 100 Continue\r\n\r\n")
		}
		stripHopHeaders(request.Header)
		request.Header.Del("Expect")
		request.Close = true
		request.RequestURI = ""
		guest.SetDeadline(time.Time{})
		remote.SetWriteDeadline(time.Now().Add(2 * time.Minute))
		if err = request.Write(remote); err != nil {
			failHTTP(guest, 502)
			return
		}
		remote.SetWriteDeadline(time.Time{})
		remote.SetReadDeadline(time.Now().Add(2 * time.Minute))
		response, err := http.ReadResponse(bufio.NewReader(remote), request)
		if err != nil {
			failHTTP(guest, 502)
			return
		}
		remote.SetReadDeadline(time.Time{})
		defer response.Body.Close()
		stripHopHeaders(response.Header)
		response.Close = true
		response.Write(guest)
		return
	}
	guest.SetDeadline(time.Time{})
	stream := bufferedConn{guest, reader}
	if s.Relay != nil {
		s.Relay(ctx, stream, remote, target)
	} else {
		flowrelay.RelayTCP(ctx, stream, remote)
	}
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c bufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }
func (c bufferedConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return c.Close()
}

func stripHopHeaders(h http.Header) {
	for _, line := range h.Values("Connection") {
		for _, key := range strings.Split(line, ",") {
			h.Del(strings.TrimSpace(key))
		}
	}
	for _, key := range []string{"Connection", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Keep-Alive", "Upgrade", "TE", "Trailer", "Transfer-Encoding"} {
		h.Del(key)
	}
}

func validTarget(target string) bool {
	host, port, err := net.SplitHostPort(target)
	n, e := strconv.ParseUint(port, 10, 16)
	return err == nil && e == nil && n != 0 && routing.ValidHost(host)
}
func failHTTP(w io.Writer, code int) {
	io.WriteString(w, "HTTP/1.1 "+strconv.Itoa(code)+" "+http.StatusText(code)+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}
func negotiate(w io.Writer, r io.Reader) (byte, socks5.Addr, error) {
	var head [3]byte
	if _, err := io.ReadFull(r, head[:2]); err != nil {
		return 0, nil, err
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return 0, nil, err
	}
	if !bytes.Contains(methods, []byte{0}) {
		w.Write([]byte{5, 255})
		return 0, nil, errors.New("unsupported authentication")
	}
	if _, err := w.Write([]byte{5, 0}); err != nil {
		return 0, nil, err
	}
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	if head[0] != 5 || head[2] != 0 {
		return 0, nil, errors.New("invalid SOCKS5 header")
	}
	addr, err := socks5.ReadAddr(r, make([]byte, socks5.MaxAddrLen))
	if err != nil {
		replySOCKS(w, 8, nil)
	}
	return head[1], addr, err
}
func replySOCKS(w io.Writer, code byte, bound socks5.Addr) error {
	if bound == nil {
		bound = socks5.Addr{1, 0, 0, 0, 0, 0, 0}
	}
	_, err := w.Write(append([]byte{5, code, 0}, bound...))
	return err
}
