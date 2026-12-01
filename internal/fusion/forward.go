package fusion

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"guestgate/internal/dnsrelay"
	"guestgate/internal/telemetry"
	"guestgate/internal/upstream"

	"github.com/threatexpert/flowrelay"
	"github.com/threatexpert/flowrelay/core/adapter"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type Command struct {
	ID, ConnectionID           uint64
	Action, Proxy, Query, Kind string
	Offset                     int
}
type LiveEvent struct {
	ID    uint64                   `json:",omitempty"`
	Error string                   `json:",omitempty"`
	Page  *upstream.ConnectionPage `json:",omitempty"`
	Stats *telemetry.SessionStats  `json:",omitempty"`
}

type forwarding struct {
	ctx      context.Context
	cancel   context.CancelFunc
	client   *upstream.Client
	sockets  *upstream.Connections
	dns      *dnsrelay.Relay
	dnsSlots chan struct{}
	link     *channel.Endpoint
	session  *flowrelay.Session
	stopTX   context.CancelFunc
	sent     chan struct{}
	send     func([]byte) error
}

func (f *forwarding) DialTCP(ctx context.Context, src, dst netip.AddrPort) (net.Conn, error) {
	if dst.Port() == 53 && f.client.FakeIPs != nil && !f.client.FakeIPs.Contains(dst.Addr()) {
		return f.dns.OpenTCP(f.ctx, dst), nil
	}
	target, err := f.client.FakeIPs.Target(dst)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 26*time.Second)
	defer cancel()
	return f.client.DialGuestTCP(ctx, target, src.String())
}

func (f *forwarding) DialUDP(ctx context.Context, _, dst netip.AddrPort) (net.PacketConn, error) {
	return f.client.DialGuestPacket(ctx, dst)
}

func serveTCP(ctx context.Context, guest adapter.TCPConn, remote net.Conn) error {
	if tracked, ok := remote.(*upstream.GuestTCP); ok {
		tracked.BindAbort(guest.Abort)
		remote = tracked.Conn
	}
	return flowrelay.RelayTCP(ctx, guest, remote)
}

func (f *forwarding) serveUDP(ctx context.Context, guest adapter.UDPConn, out flowrelay.Outbound) error {
	id := guest.ID()
	dst, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return errors.New("无效的目的地址")
	}
	if id.LocalPort != 53 || f.client.FakeIPs.Contains(dst) {
		return flowrelay.ForwardUDP(ctx, guest, out)
	}
	select {
	case f.dnsSlots <- struct{}{}:
		defer func() { <-f.dnsSlots }()
	default:
		return nil
	}
	target := netip.AddrPortFrom(dst.Unmap(), 53)
	msg := make([]byte, 65535)
	for {
		guest.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, from, err := guest.ReadFrom(msg)
		if err != nil {
			return err
		}
		queryCtx, cancel := context.WithTimeout(ctx, 26*time.Second)
		reply, err := f.dns.Exchange(queryCtx, target, msg[:n])
		cancel()
		if err != nil {
			continue
		}
		if _, err = guest.WriteTo(reply, from); err != nil {
			return err
		}
	}
}

func newForwarding(parent context.Context, c *upstream.Client, send func([]byte) error) (*forwarding, error) {
	ctx, cancel := context.WithCancel(parent)
	f := &forwarding{
		ctx: ctx, cancel: cancel, client: c, sockets: c.TrackConnections(),
		dns: dnsrelay.New(ctx, c), dnsSlots: make(chan struct{}, 64),
		link: channel.New(256, 1500, ""), send: send,
	}
	session, err := flowrelay.Start(ctx, flowrelay.Config{
		Link: f.link, Outbound: f, RejectIPv6: true, ServeTCP: serveTCP, ServeUDP: f.serveUDP,
	})
	if err != nil {
		cancel()
		f.link.Close()
		f.sockets.Close()
		<-f.dns.Done()
		return nil, err
	}
	f.session = session
	return f, nil
}
func (f *forwarding) write(p *stack.PacketBuffer) error {
	defer p.DecRef()
	b := p.ToBuffer()
	defer b.Release()
	return f.send(b.Flatten())
}
func (f *forwarding) transmit(onError func()) {
	ctx, stop := context.WithCancel(f.ctx)
	f.stopTX = stop
	f.sent = make(chan struct{})
	go func() {
		defer close(f.sent)
		for {
			p := f.link.ReadContext(ctx)
			if p == nil {
				return
			}
			if f.write(p) != nil {
				onError()
				return
			}
		}
	}()
}
func (f *forwarding) stopTransmit() {
	if f.stopTX != nil {
		f.stopTX()
		<-f.sent
		f.stopTX = nil
	}
}
func (f *forwarding) flush() error {
	for p := f.link.Read(); p != nil; p = f.link.Read() {
		if err := f.write(p); err != nil {
			return err
		}
	}
	return nil
}
func (f *forwarding) close(reset bool) error {
	f.stopTransmit()
	var flush func() error
	if reset {
		flush = f.flush
	}
	err := f.session.CloseWithReset(flush)
	f.cancel()
	f.sockets.Close()
	<-f.dns.Done()
	return err
}

type liveRoute struct {
	f      *forwarding
	stats  telemetry.SessionStats
	sample telemetry.Sample
	up     uint64
	down   atomic.Uint64
	probe  chan dnsrelay.Health
	emit   func(LiveEvent)
}

func (l *liveRoute) publish() {
	l.stats.TCPConnections, l.stats.UDPControls = l.f.sockets.Counts()
	l.emit(LiveEvent{Stats: &l.stats})
}
func (l *liveRoute) startProbe(dns netip.Addr) {
	if l.probe != nil {
		return
	}
	ch := make(chan dnsrelay.Health, 1)
	l.probe = ch
	l.stats.Probing = true
	l.publish()
	go func(f *forwarding) { ch <- f.dns.Check(f.ctx, dns) }(l.f)
}
func (l *liveRoute) command(ctx context.Context, c Command, dns netip.Addr, onError func()) error {
	response := LiveEvent{ID: c.ID}
	var err error
	switch c.Action {
	case "probe":
		l.startProbe(dns)
	case "connections":
		page := l.f.sockets.Page(c.Offset, c.Query, c.Kind)
		response.Page = &page
	case "disconnect-one":
		err = l.f.sockets.Disconnect(c.ConnectionID)
	case "disconnect", "switch":
		var client *upstream.Client
		if c.Action == "switch" {
			client, err = upstream.Parse(c.Proxy)
		} else {
			client, err = l.f.client.FreshTransport()
		}
		if err != nil {
			break
		}
		var next *forwarding
		client.FakeIPs = l.f.client.FakeIPs
		next, err = newForwarding(ctx, client, l.f.send)
		if err != nil {
			break
		}
		if err = l.f.close(true); err != nil {
			next.close(false)
			return err
		}
		l.f = next
		l.probe = nil
		l.stats.Probing = false
		l.stats.Health = dnsrelay.Health{}
		l.stats.Server = client.Display()
		next.transmit(onError)
		l.publish()
	default:
		err = errors.New("未知的会话操作")
	}
	if err != nil {
		response.Error = err.Error()
	}
	l.emit(response)
	return nil
}
