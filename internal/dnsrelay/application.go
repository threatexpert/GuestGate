package dnsrelay

import (
	"context"
	"errors"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"guestgate/internal/routing"
	"guestgate/internal/upstream"
)

var ErrSilent = errors.New("按应用代理忽略此 DNS 查询")

// Gateway and direct names always take priority over general DNS forwarding.
func (r *Relay) applicationDNS(ctx context.Context, routes *upstream.GuestRoutes, wire []byte, tcp bool) ([]byte, error) {
	var msg dnsmessage.Message
	if msg.Unpack(wire) != nil || msg.Response || msg.OpCode != 0 || msg.Truncated || len(msg.Questions) != 1 || len(msg.Answers) != 0 || len(msg.Authorities) != 0 {
		return nil, ErrSilent
	}
	q := msg.Questions[0]
	if q.Class != dnsmessage.ClassINET {
		return nil, ErrSilent
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	alias := strings.ToLower(routes.AppName)
	if name == alias {
		reply := dnsmessage.Message{Header: dnsmessage.Header{ID: msg.ID, Response: true, RecursionDesired: msg.RecursionDesired, RecursionAvailable: true}, Questions: msg.Questions}
		if q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL {
			if r.Gateway == nil {
				return nil, ErrSilent
			}
			ip := r.Gateway()
			if !ip.Is4() {
				return nil, ErrSilent
			}
			reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class}, Body: &dnsmessage.AResource{A: ip.As4()}}}
		}
		return reply.Pack()
	}
	if routes.Rules.BlocksDomain(name) {
		return nil, ErrSilent
	}
	if routes.FakeIP || routes.Rules.HasDirectDomain(name) {
		if routes.FakeIP {
			// Synthesize locally even when the client requests DNSSEC or sends EDNS options.
			msg.AuthenticData = false
			msg.Additionals = nil
			var err error
			if wire, err = msg.Pack(); err != nil {
				return nil, ErrSilent
			}
		}
		if reply, ok := routes.FakeIPs.Answer(ctx, wire, tcp); ok {
			return reply, nil
		}
		return nil, ErrSilent
	}
	if !routes.AutoCertificate {
		return nil, ErrSilent
	}
	// Never open arbitrary guest-selected :53 destinations via the certificate option.
	resolver := routes.Resolver()
	if !resolver.IsValid() || routes.Target(resolver.String()) == routing.Block {
		return nil, ErrSilent
	}
	ctx, cancel := context.WithTimeout(ctx, guestQueryTimeout)
	defer cancel()
	var reply []byte
	var err error
	if tcp {
		reply, err = exchangeTCPDNS(ctx, r.upstream, resolver.String(), wire)
	} else {
		reply, err = r.proxyDNS(ctx, resolver, wire)
	}
	if err == nil && routes.Rules.MatchesBlockedName(name) && !routes.FakeIPs.RememberBlockedAnswer(name, reply) {
		return nil, ErrSilent
	}
	return reply, err
}
