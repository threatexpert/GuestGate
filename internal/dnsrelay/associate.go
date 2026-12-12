package dnsrelay

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/proxy"

	"guestgate/internal/routing"
	"guestgate/internal/upstream"
)

func exchangeTCPDNS(ctx context.Context, dialer proxy.ContextDialer, target string, query []byte) ([]byte, error) {
	c, err := dialer.DialContext(upstream.WithPurpose(ctx, "DNS TCP", target), "tcp", target)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return queryDNSConn(ctx, c, query)
}

// OpenTCP serves DNS-over-TCP from the guest on a session-owned stream.
// Unhandled questions use the route configured for the requested resolver.
func (r *Relay) OpenTCP(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	if routes := r.upstream.Routes(); routes.AppPort == 0 && routes.Target(target.String()) == routing.Block {
		return nil, routing.ErrBlocked
	}
	guest, local := net.Pipe()
	go func() {
		defer local.Close()
		stop := context.AfterFunc(ctx, func() { local.Close() })
		defer stop()
		var remote net.Conn
		var remoteAction routing.Action
		defer func() {
			if remote != nil {
				remote.Close()
			}
		}()
		for {
			local.SetReadDeadline(time.Now().Add(30 * time.Second))
			frame, err := readDNSFrame(local)
			if err != nil {
				return
			}
			routes := r.upstream.Routes()
			var reply []byte
			var ok bool
			action := routes.Target(target.String())
			if routes.AppPort != 0 {
				reply, err = r.applicationDNS(ctx, routes, frame[2:], true)
				if err != nil {
					continue
				}
				ok = true
			} else {
				if action == routing.Block {
					return
				}
				reply, ok = routes.FakeIPs.Answer(ctx, frame[2:], true)
			}
			if ok {
				answer := binary.BigEndian.AppendUint16(nil, uint16(len(reply)))
				local.SetWriteDeadline(time.Now().Add(30 * time.Second))
				r.upstream.Traffic.DNS(reply)
				if _, err = local.Write(append(answer, reply...)); err != nil {
					return
				}
				continue
			}
			if remote != nil && action != remoteAction {
				return
			}
			if remote == nil {
				remoteAction = action
				remote, err = r.upstream.DialGuestStream(upstream.WithPurpose(ctx, "DNS TCP", target.String()), target.String(), routes)
				if err != nil {
					return
				}
				// One tunnel preserves pipelining and multi-frame responses.
				// net.Pipe serializes each complete frame with local answers.
				go func(up net.Conn) {
					defer local.Close()
					for {
						answer, err := readDNSFrame(up)
						if err != nil {
							return
						}
						local.SetReadDeadline(time.Now().Add(30 * time.Second))
						local.SetWriteDeadline(time.Now().Add(30 * time.Second))
						r.upstream.Traffic.DNS(answer[2:])
						if _, err = local.Write(answer); err != nil {
							return
						}
					}
				}(remote)
			}
			remote.SetWriteDeadline(time.Now().Add(26 * time.Second))
			if _, err = remote.Write(frame); err != nil {
				return
			}
		}
	}()
	return guest, nil
}

func readDNSFrame(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < 12 {
		return nil, errors.New("invalid TCP DNS message length")
	}
	frame := make([]byte, 2+n)
	copy(frame, size[:])
	_, err := io.ReadFull(r, frame[2:])
	return frame, err
}

func queryDNSConn(ctx context.Context, c net.Conn, query []byte) ([]byte, error) {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		c.SetDeadline(deadline)
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if _, err := c.Write(append(frame, query...)); err != nil {
		return nil, err
	}
	response, err := readDNSFrame(c)
	if err != nil {
		return nil, err
	}
	reply := response[2:]
	if reply[2]&0x80 == 0 || binary.BigEndian.Uint16(reply) != binary.BigEndian.Uint16(query) {
		return nil, errors.New("invalid TCP DNS response")
	}
	return reply, nil
}
