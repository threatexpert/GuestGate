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
	Rules   routing.Rules
	FakeIPs *fakeip.Table
	full    bool
	subnet  netip.Prefix
	dns     netip.Addr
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
	return c.publishRoutes(GuestRoutes{Rules: rules, full: full, subnet: subnet, dns: dns})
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
	enabled := next.full || next.Rules.HasDomains()
	if next.FakeIPs == nil && enabled {
		next.FakeIPs = fakeip.New(next.subnet, next.dns)
	}
	if next.FakeIPs != nil {
		var onlyDomains func(string) bool
		if !next.full {
			onlyDomains = next.Rules.MatchesBlockedName
		}
		needsPool := next.full || next.Rules.HasPortDomainBlock()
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
// host DNS answers only enforce blocks on real-IP connections.
func (r *GuestRoutes) Target(target string) routing.Action {
	action := r.Rules.Target(target, r.full)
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
	switch routes.Target(target) {
	case routing.Block:
		return nil, routing.ErrBlocked
	case routing.Direct:
		return c.dialDirect(ctx, "tcp", target)
	default:
		return c.DialContext(ctx, "tcp", target)
	}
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
