package fusion

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	"guestgate/internal/dnsrelay"
	"guestgate/internal/telemetry"
	"guestgate/internal/upstream"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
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
	ctx     context.Context
	cancel  context.CancelFunc
	client  *upstream.Client
	sockets *upstream.Connections
	handler *dnsHandler
	link    *channel.Endpoint
	tunnel  *tunnel.Tunnel
	stopTX  context.CancelFunc
	sent    chan struct{}
	send    func([]byte) error
}

func (h *dnsHandler) DialTCP(ctx context.Context, id stack.TransportEndpointID) (net.Conn, error) {
	dst, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return nil, errors.New("无效的目的地址")
	}
	src, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	ctx, cancel := context.WithTimeout(ctx, 26*time.Second)
	defer cancel()
	peer := netip.AddrPortFrom(dst, id.LocalPort)
	if id.LocalPort == 53 && h.client.FakeIPs != nil && !h.client.FakeIPs.Contains(dst) {
		return h.relay.OpenTCP(h.ctx, peer), nil
	}
	target, err := h.client.FakeIPs.Target(peer)
	if err != nil {
		return nil, err
	}
	return h.client.DialGuestTCP(ctx, target, netip.AddrPortFrom(src, id.RemotePort).String())
}
func (h *dnsHandler) HandleTCPConnected(guest adapter.TCPConn, remote net.Conn) {
	if tracked, ok := remote.(*upstream.GuestTCP); ok {
		if ep, ok := h.stack.FindTransportEndpoint(header.IPv4ProtocolNumber, tcp.ProtocolNumber, guest.ID(), 0).(*tcp.Endpoint); ok {
			tracked.BindAbort(ep.Abort)
		}
		remote = tracked.Conn
	}
	h.DeferredTCPHandler.HandleTCPConnected(guest, remote)
}
func newForwarding(parent context.Context, c *upstream.Client, send func([]byte) error) (*forwarding, error) {
	ctx, cancel := context.WithCancel(parent)
	f := &forwarding{ctx: ctx, cancel: cancel, client: c, sockets: c.TrackConnections(), link: channel.New(256, 1500, ""), send: send}
	f.tunnel = tunnel.New(proxyClient{ctx, c}, statistic.DefaultManager)
	f.tunnel.ProcessAsync()
	h := &dnsHandler{DeferredTCPHandler: tunnel.NewDeferredTCPHandler(ctx, f.tunnel), ctx: ctx, relay: dnsrelay.New(ctx, c), slots: make(chan struct{}, 64), client: c}
	f.handler = h
	st, err := core.CreateStack(&core.Config{LinkEndpoint: f.link, TransportHandler: h, RejectIPv6: true, DeferredTCP: &core.DeferredTCPConfig{Context: ctx}})
	if err != nil {
		f.close()
		return nil, err
	}
	h.stack = st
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
func (f *forwarding) resetGuests() error {
	f.stopTransmit()
	if err := f.flush(); err != nil {
		return err
	}
	for _, ep := range f.handler.stack.RegisteredEndpoints() {
		if t, ok := ep.(*tcp.Endpoint); ok {
			t.Abort()
			if err := f.flush(); err != nil {
				return err
			}
		}
	}
	return nil
}
func (f *forwarding) close() {
	f.cancel()
	f.stopTransmit()
	f.sockets.Close()
	f.handler.Close()
	if st := f.handler.stack; st != nil {
		st.Close()
		st.Wait()
	}
	f.tunnel.Close()
	f.link.Close()
	<-f.handler.relay.Done()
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
	go func(f *forwarding) { ch <- f.handler.relay.Check(f.ctx, dns) }(l.f)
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
		if err = l.f.resetGuests(); err != nil {
			next.close()
			return err
		}
		l.f.close()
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
