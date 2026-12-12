package fusion

import (
	"context"
	"errors"
	"guestgate/internal/traffic"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"guestgate/internal/appproxy"
	"guestgate/internal/dnsrelay"
	"guestgate/internal/filebridge"
	"guestgate/internal/guestipv6"
	"guestgate/internal/telemetry"
	"guestgate/internal/upstream"

	"github.com/threatexpert/flowrelay"
	"github.com/threatexpert/flowrelay/core/adapter"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type Command struct {
	TrafficQuery               traffic.Query
	File                       *filebridge.Command `json:",omitempty"`
	PortMappings, RouteRules   string
	ID, ConnectionID           uint64
	Action, Proxy, Query, Kind string
	Offset                     int
}
type LiveEvent struct {
	PKI     string                   `json:",omitempty"`
	Traffic *traffic.Page            `json:",omitempty"`
	File    *filebridge.Result       `json:",omitempty"`
	ID      uint64                   `json:",omitempty"`
	Error   string                   `json:",omitempty"`
	Page    *upstream.ConnectionPage `json:",omitempty"`
	Stats   *telemetry.SessionStats  `json:",omitempty"`
}

type forwarding struct {
	apps      appproxy.Server
	files     filebridge.Bridge
	gatewayIP netip.Addr
	ctx       context.Context
	cancel    context.CancelFunc
	client    *upstream.Client
	sockets   *upstream.Connections
	dns       *dnsrelay.Relay
	dnsSlots  chan struct{}
	link      *channel.Endpoint
	session   *flowrelay.Session
	stopTX    context.CancelFunc
	sent      chan struct{}
	send      func([]byte, uint16) error
}

func (f *forwarding) DialTCP(ctx context.Context, src, dst netip.AddrPort) (net.Conn, error) {
	// Replies to mapped connections are consumed by their stack endpoint.
	if dst.Addr() == f.gatewayIP {
		if port := f.client.Routes().AppPort; port != 0 {
			if dst.Port() == port {
				return f.apps.Endpoint(src, dst), nil
			}
			if dst.Port() == 53 {
				return f.dns.OpenTCP(f.ctx, dst)
			}
		}
		if conn, matched, err := f.files.Dial(dst.Port()); matched {
			return conn, err
		}
		return nil, errors.New("虚拟网关未开放此端口")
	}
	routes := f.client.Routes()
	if dst.Port() == 53 && !routes.FakeIPs.Contains(dst.Addr()) {
		return f.dns.OpenTCP(f.ctx, dst)
	}
	target, err := routes.FakeIPs.Target(dst)
	if err != nil {
		return nil, err
	}
	if ep := f.apps.CertificateEndpoint(routes, src, dst, target); ep != nil {
		return ep, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 26*time.Second)
	defer cancel()
	return f.client.DialGuestTCP(ctx, target, src.String())
}

func (f *forwarding) DialUDP(ctx context.Context, _, dst netip.AddrPort) (net.PacketConn, error) {
	return f.client.DialGuestPacket(ctx, dst)
}

func serveTCP(ctx context.Context, guest adapter.TCPConn, remote net.Conn) error {
	if endpoint, ok := remote.(*appproxy.Endpoint); ok {
		endpoint.Serve(ctx, guest)
		return nil
	}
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
	if dst == f.gatewayIP {
		if f.client.Routes().AppPort == 0 {
			return nil
		}
		if id.LocalPort != 53 {
			src, ok := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
			if ok {
				f.apps.ServeUDP(guest, netip.AddrPortFrom(src.Unmap(), id.RemotePort), id.LocalPort)
			}
			return nil
		}
	}
	if id.LocalPort != 53 || f.client.Routes().FakeIPs.Contains(dst) {
		return flowrelay.ForwardUDP(ctx, guest, out)
	}
	select {
	case f.dnsSlots <- struct{}{}:
		defer func() { <-f.dnsSlots }()
	default:
		return nil
	}
	target := netip.AddrPortFrom(dst.Unmap(), 53)
	return dnsrelay.ServeGuest(ctx, guest, func(queryCtx context.Context, msg []byte) ([]byte, error) {
		return f.dns.Exchange(queryCtx, target, msg)
	})
}

func newForwarding(parent context.Context, c *upstream.Client, gatewayIP netip.Addr, send func([]byte, uint16) error, enableIPv6 bool) (*forwarding, error) {
	ctx, cancel := context.WithCancel(parent)
	f := &forwarding{
		gatewayIP: gatewayIP, ctx: ctx, cancel: cancel, client: c, sockets: c.TrackConnections(),
		dns: dnsrelay.New(ctx, c), dnsSlots: make(chan struct{}, 64),
		link: channel.New(256, 1500, ""), send: send,
	}
	f.apps.Client = c
	f.dns.Gateway = func() netip.Addr { return gatewayIP }
	f.files.ReservedPort = c.Routes().AppPort
	session, err := dnsrelay.StartGuestSession(ctx, flowrelay.Config{
		Link: f.link, Outbound: f, RejectIPv6: !enableIPv6, ServeTCP: serveTCP, ServeUDP: f.serveUDP,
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
	data := b.Flatten()
	kind := uint16(0x0800)
	if header.IPVersion(data) == 6 {
		kind = guestipv6.EtherType
	}
	return f.send(data, kind)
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
	f.files.Close()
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
	f       *forwarding
	stats   telemetry.SessionStats
	sample  telemetry.Sample
	up      uint64
	down    atomic.Uint64
	probe   chan dnsrelay.Health
	ipv6    *guestipv6.Router
	v6Probe <-chan bool
	emit    func(LiveEvent)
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

func (l *liveRoute) startIPv6Probe() {
	if l.ipv6 != nil && l.v6Probe == nil {
		l.stats.IPv6 = "probing"
		l.v6Probe = dnsrelay.ProbeIPv6(l.f.ctx, l.f.client)
	}
}
func (l *liveRoute) command(ctx context.Context, c Command, dns netip.Addr, onError func()) error {
	response := LiveEvent{ID: c.ID}
	var err error
	switch c.Action {
	case "probe":
		l.startProbe(dns)
		l.startIPv6Probe()
	case "traffic":
		// Sorting a large snapshot must not pause the guest frame loop.
		meter, emit := l.f.client.Traffic, l.emit
		go func() { page := meter.Page(c.TrafficQuery); emit(LiveEvent{ID: c.ID, Traffic: &page}) }()
		return nil
	case "connections":
		page := l.f.sockets.Page(c.Offset, c.Query, c.Kind)
		response.Page = &page
	case "routing-rules":
		err = l.f.client.UpdateRoutingRules(c.RouteRules)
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
		client.InheritRoutes(l.f.client)
		next, err = newForwarding(ctx, client, l.f.gatewayIP, l.f.send, l.ipv6 != nil)
		if err != nil {
			break
		}
		if l.ipv6 != nil && c.Action == "switch" {
			if err := l.ipv6.SetActive(false); err != nil {
				next.close(false)
				return err
			}
		}
		if err = l.f.close(true); err != nil {
			next.close(false)
			return err
		}
		next.apps.CertificateLog = l.f.apps.CertificateLog
		l.f = next
		l.probe = nil
		l.stats.Probing = false
		l.stats.Health = dnsrelay.Health{}
		l.stats.Server = client.Display()
		next.transmit(onError)
		l.v6Probe = nil
		l.startIPv6Probe()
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
