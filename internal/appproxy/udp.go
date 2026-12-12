package appproxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/threatexpert/flowrelay/socks5"
	"guestgate/internal/routing"
	"guestgate/internal/upstream"
)

type association struct {
	client   netip.Addr
	gateway  netip.Addr
	port     uint16
	upstream net.Conn
	ctx      context.Context
	cancel   context.CancelFunc
	bound    bool
}

func (s *Server) register(a *association) uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions == nil {
		s.sessions = make(map[uint16]*association)
	}
	if len(s.sessions) >= 1024 {
		return 0
	}
	var seed [2]byte
	rand.Read(seed[:])
	for i := 0; i < 16384; i++ {
		port := uint16(49152 + (int(binary.BigEndian.Uint16(seed[:]))+i)%16384)
		if s.sessions[port] == nil && port != s.Client.Routes().AppPort {
			s.sessions[port] = a
			return port
		}
	}
	return 0
}

// Each UDP relay is owned by one TCP control stream and by one guest endpoint.
func (s *Server) associate(ctx context.Context, guest net.Conn, r io.Reader, ip, gateway netip.Addr, requested socks5.Addr) {
	control, udp, err := s.Client.Associate(upstream.WithPurpose(ctx, upstream.UDPControl, "SOCKS5 UDP"))
	if err != nil {
		replySOCKS(guest, 7, nil)
		return
	}
	defer control.Close()
	defer udp.Close()
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	a := &association{client: ip, gateway: gateway, port: binary.BigEndian.Uint16(requested[len(requested)-2:]), upstream: udp, ctx: lifetime, cancel: cancel}
	port := s.register(a)
	if port == 0 {
		replySOCKS(guest, 1, nil)
		return
	}
	defer func() { s.mu.Lock(); delete(s.sessions, port); s.mu.Unlock() }()
	if replySOCKS(guest, 0, socks5.SerializeAddr("", gateway, port)) != nil {
		return
	}
	guest.SetDeadline(time.Time{})
	stop := context.AfterFunc(lifetime, func() { guest.Close(); control.Close(); udp.Close() })
	defer stop()
	go func() { io.Copy(io.Discard, control); cancel() }()
	io.Copy(io.Discard, r)
}

// ServeUDP is called with an already connected virtual datagram endpoint.
func (s *Server) ServeUDP(guest net.Conn, src netip.AddrPort, port uint16) {
	s.mu.Lock()
	a := s.sessions[port]
	if a == nil || a.bound || a.client != src.Addr() || (a.port != 0 && a.port != src.Port()) {
		s.mu.Unlock()
		return
	}
	a.bound = true
	s.mu.Unlock()
	stop := context.AfterFunc(a.ctx, func() { guest.Close() })
	defer stop()
	var workers sync.WaitGroup
	// Closing the association releases all reply readers, including direct peers.
	defer func() { a.cancel(); guest.Close(); a.upstream.Close(); workers.Wait() }()
	workers.Go(func() {
		defer a.cancel()
		buf := make([]byte, 65535)
		for {
			n, err := a.upstream.Read(buf)
			if err != nil {
				return
			}
			addr, _, err := socks5.DecodeUDPPacket(buf[:n])
			if err != nil || !validTarget(addr.String()) || s.Client.Routes().Target(addr.String()) == routing.Block {
				continue
			}
			if _, err = guest.Write(buf[:n]); err != nil {
				return
			}
		}
	})
	direct := make(map[string]net.Conn)
	var previous string
	buf := make([]byte, 65535)
	for {
		n, err := guest.Read(buf)
		if err != nil {
			return
		}
		addr, data, err := socks5.DecodeUDPPacket(buf[:n])
		if err != nil {
			continue
		}
		original := addr.String()
		target := s.resolveTarget(original)
		if !validTarget(target) {
			continue
		}
		if previous != target {
			s.Client.Traffic.ProxyTarget(src, netip.AddrPortFrom(a.gateway, port), 17, target)
			previous = target
		}
		switch s.Client.Routes().Target(target) {
		case routing.Block:
			continue
		case routing.Direct:
			c := direct[target]
			if c == nil {
				if len(direct) >= 64 {
					continue
				}
				c, err = s.Client.DialDirectUDP(a.ctx, target)
				if err != nil {
					continue
				}
				direct[target] = c
				sender := socks5.ParseAddr(c.RemoteAddr())
				if target != original {
					sender = append(socks5.Addr(nil), addr...)
				}
				workers.Go(func() {
					stop := context.AfterFunc(a.ctx, func() { c.Close() })
					defer stop()
					defer c.Close()
					p := make([]byte, 65535)
					for {
						n, err := c.Read(p)
						if err != nil {
							return
						}
						if s.Client.Routes().Target(target) != routing.Direct {
							continue
						}
						frame, err := socks5.EncodeUDPPacket(sender, p[:n])
						if err != nil {
							return
						}
						if _, err = guest.Write(frame); err != nil {
							return
						}
					}
				})
			}
			c.Write(data)
		default:
			frame := buf[:n]
			if original != target {
				frame, err = socks5.EncodeUDPPacket(socks5.ParseAddrString(target), data)
				if err != nil {
					continue
				}
			}
			if _, err = a.upstream.Write(frame); err != nil {
				return
			}
		}
	}
}
