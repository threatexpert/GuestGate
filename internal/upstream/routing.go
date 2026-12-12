package upstream

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"

	"guestgate/internal/fakeip"
	"guestgate/internal/routing"
)

// Published snapshots are immutable. The session command loop serializes writes.
type GuestRoutes struct {
	AppName         string
	AppPort         uint16
	Rules           routing.Rules
	FakeIPs         *fakeip.Table
	FakeIP          bool
	AutoCertificate bool
	subnet          netip.Prefix
	dns             netip.Addr
}

var defaultRoutes GuestRoutes

func (c *Client) Routes() *GuestRoutes {
	if r := c.routes.Load(); r != nil {
		return r
	}
	return &defaultRoutes
}

func (c *Client) InheritRoutes(old *Client) {
	c.Traffic = old.Traffic
	c.routes.Store(old.routes.Load())
}

func (c *Client) ConfigureRouting(rules routing.Rules, full bool, subnet netip.Prefix, dns netip.Addr) error {
	return c.ConfigureMode(rules, full, routing.AppProxy{}, subnet, dns)
}

func (c *Client) ConfigureMode(rules routing.Rules, full bool, mode routing.AppProxy, subnet netip.Prefix, dns netip.Addr) error {
	name, port, err := mode.Endpoint()
	if err != nil {
		return err
	}
	return c.publishRoutes(GuestRoutes{
		Rules: rules, FakeIP: full, subnet: subnet, dns: dns, AppName: name, AppPort: port,
		AutoCertificate: mode.Enabled && mode.AutoCertificate,
	})
}

func (r *GuestRoutes) Resolver() netip.AddrPort {
	return netip.AddrPortFrom(r.dns, 53)
}

func (r *GuestRoutes) AppEndpoint() string {
	if r.AppPort == 0 {
		return ""
	}
	return net.JoinHostPort(r.AppName, strconv.Itoa(int(r.AppPort)))
}

func (r *GuestRoutes) rawAction(target string) routing.Action {
	action := r.Target(target)
	if r.AppPort != 0 && action == routing.Proxy {
		return routing.Block
	}
	return action
}

func (c *Client) UpdateRoutingRules(raw string) error {
	rules, err := routing.Parse(raw)
	if err != nil {
		return err
	}
	next := *c.Routes()
	next.Rules = rules
	return c.publishRoutes(next)
}

func (c *Client) publishRoutes(next GuestRoutes) error {
	enabled := next.FakeIP || next.Rules.HasDomains()
	if next.FakeIPs == nil && enabled {
		next.FakeIPs = fakeip.New(next.subnet, next.dns)
	}
	if next.FakeIPs != nil {
		var onlyDomains func(string) bool
		if !next.FakeIP {
			onlyDomains = next.Rules.MatchesBlockedName
		}
		needsPool := next.FakeIP || (next.AppPort == 0 && next.Rules.HasPortDomainBlock())
		var err error
		next.FakeIPs, err = next.FakeIPs.WithPolicy(onlyDomains, next.Rules.BlocksDomain, next.Rules.HasDirectDomain, !needsPool)
		if err != nil {
			return err
		}
	}
	c.routes.Store(&next)
	return nil
}

// A name recovered from full FakeIP can select a direct route. Remembered
// real DNS answers only enforce blocks on real-IP connections.
func (r *GuestRoutes) Target(target string) routing.Action {
	action := r.Rules.Target(target, r.FakeIP || r.AppPort != 0)
	if r.FakeIPs == nil || action == routing.Block {
		return action
	}
	peer, err := netip.ParseAddrPort(target)
	if err != nil {
		return action
	}
	for _, name := range r.FakeIPs.RealNames(peer.Addr()) {
		if r.Rules.Target(net.JoinHostPort(name, strconv.Itoa(int(peer.Port()))), false) == routing.Block {
			return routing.Block
		}
	}
	return action
}

// DialGuestStream also serves TCP DNS that needs a real resolver connection.
// Upstream checks use DialContext and always measure the selected proxy.
func (c *Client) DialGuestStream(ctx context.Context, target string, routes *GuestRoutes) (net.Conn, error) {
	return c.dialStream(ctx, target, routes.Target(target))
}
func (c *Client) dialStream(ctx context.Context, target string, action routing.Action) (net.Conn, error) {
	switch action {
	case routing.Block:
		return nil, routing.ErrBlocked
	case routing.Direct:
		return c.dialDirect(ctx, "tcp", target)
	default:
		return c.DialContext(ctx, "tcp", target)
	}
}

func (c *Client) DialDirectUDP(ctx context.Context, target string) (net.Conn, error) {
	return c.dialDirect(ctx, "udp", target)
}

func (c *Client) dialDirect(ctx context.Context, network, target string) (net.Conn, error) {
	// Apply IP blocks to each host-resolved address before connect, too.
	d := controlDialer{connections: c.transport.connections, control: func(_, address string, _ syscall.RawConn) error {
		if c.Routes().Target(address) == routing.Block {
			return routing.ErrBlocked
		}
		return nil
	}}
	return d.DialContext(WithPurpose(ctx, strings.ToUpper(network)+" 直连", target), network, target)
}

// A connected host UDP socket only receives replies from its selected peer.
// The guest-facing peer can be a synthetic address for a domain rule.
type directPacket struct {
	net.Conn
	peer *net.UDPAddr
}

func (p *directPacket) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr == nil || addr.String() != p.peer.String() {
		return 0, errors.New("UDP 直连目的地址不匹配")
	}
	return p.Write(b)
}
func (p *directPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.peer, err
}
