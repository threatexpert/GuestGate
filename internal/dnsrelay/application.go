package dnsrelay

import (
	"context"
	"errors"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"guestgate/internal/upstream"
)

var ErrSilent = errors.New("按应用代理忽略此 DNS 查询")

// Match only the configured DNS name. Never fall through to a remote resolver.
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
	if routes.Rules.HasDirectDomain(name) && !routes.Rules.BlocksDomain(name) {
		if reply, ok := routes.FakeIPs.Answer(ctx, wire, tcp); ok {
			return reply, nil
		}
	}
	return nil, ErrSilent
}
