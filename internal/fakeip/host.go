package fakeip

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The system address lookup API does not expose DNS TTLs. Keep guest caching
// short and allow time for an answer to arrive and a connection to start.
const hostTTL = 60 * time.Second

func (t *Table) hostAnswer(ctx context.Context, name string, query, reply dnsmessage.Message, tcp bool, lookup func(context.Context, string, string) ([]netip.Addr, error)) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Ask for both families so a name with only IPv4 has a successful empty AAAA answer.
	addrs, err := lookup(ctx, "ip", name)
	q := reply.Questions[0]
	header := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: uint32(hostTTL / time.Second)}
	var returned []netip.Addr
	if err != nil {
		reply.RCode = dnsmessage.RCodeServerFailure
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			reply.RCode = dnsmessage.RCodeNameError
		}
	} else {
		for _, ip := range addrs {
			ip = ip.Unmap()
			var body dnsmessage.ResourceBody
			switch {
			case q.Type == dnsmessage.TypeA && ip.Is4():
				body = &dnsmessage.AResource{A: ip.As4()}
			case q.Type == dnsmessage.TypeAAAA && ip.Is6() && ip.Zone() == "":
				body = &dnsmessage.AAAAResource{AAAA: ip.As16()}
			default:
				continue
			}
			reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: header, Body: body})
			returned = append(returned, ip)
		}
	}

	limit := 512
	for _, rr := range query.Additionals {
		if rr.Header.Type == dnsmessage.TypeOPT {
			limit = min(max(int(rr.Header.Class), 512), 1232)
			reply.Additionals = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: dnsmessage.Class(limit)}, Body: &dnsmessage.OPTResource{}}}
			break
		}
	}
	data, err := reply.Pack()
	if err != nil {
		return nil, false
	}
	if (!tcp && len(data) > limit) || len(data) > 65535 {
		reply.Truncated = true
		reply.Answers = nil
	} else if len(returned) == 0 || t.rememberReal(name, returned, 2*hostTTL) {
		return data, true
	} else {
		// Do not return an address we cannot associate safely with its rules.
		reply.RCode = dnsmessage.RCodeServerFailure
		reply.Answers = nil
	}
	data, err = reply.Pack()
	return data, err == nil
}

// RememberBlockedAnswer keeps port-specific blocks effective when per-app
// DNS returns real addresses. Only follow aliases rooted at the queried name.
func (t *Table) RememberBlockedAnswer(name string, wire []byte) bool {
	var msg dnsmessage.Message
	normalize := func(n dnsmessage.Name) string { return strings.ToLower(strings.TrimSuffix(n.String(), ".")) }
	if msg.Unpack(wire) != nil || !msg.Response || len(msg.Questions) != 1 || normalize(msg.Questions[0].Name) != name {
		return false
	}
	aliases := make(map[string]string)
	for _, rr := range msg.Answers {
		if c, ok := rr.Body.(*dnsmessage.CNAMEResource); ok && rr.Header.Class == dnsmessage.ClassINET {
			aliases[normalize(rr.Header.Name)] = normalize(c.CNAME)
		}
	}
	chain := make(map[string]bool)
	for n := name; n != "" && !chain[n]; n = aliases[n] {
		chain[n] = true
	}
	var ips []netip.Addr
	lifetime := 2 * hostTTL
	for _, rr := range msg.Answers {
		if rr.Header.Class != dnsmessage.ClassINET || !chain[normalize(rr.Header.Name)] {
			continue
		}
		switch v := rr.Body.(type) {
		case *dnsmessage.AResource:
			ips = append(ips, netip.AddrFrom4(v.A))
		case *dnsmessage.AAAAResource:
			ips = append(ips, netip.AddrFrom16(v.AAAA).Unmap())
		default:
			continue
		}
		lifetime = max(lifetime, time.Duration(rr.Header.TTL)*time.Second)
	}
	return len(ips) == 0 || t.rememberReal(name, ips, lifetime)
}

func (t *Table) rememberReal(name string, ips []netip.Addr, lifetime time.Duration) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if now.Sub(t.lastSweep) >= hostTTL {
		for ip, names := range t.realNames {
			for n, expires := range names {
				if !expires.After(now) {
					delete(names, n)
					t.realCount--
				}
			}
			if len(names) == 0 {
				delete(t.realNames, ip)
			}
		}
		t.lastSweep = now
	}
	needed := 0
	for _, ip := range ips {
		if t.names[ip] != "" {
			return false
		}
		if _, exists := t.realNames[ip][name]; !exists {
			needed++
		}
	}
	if t.realCount+needed > 65536 {
		return false
	}
	if t.realNames == nil {
		t.realNames = make(map[netip.Addr]map[string]time.Time)
	}
	for _, ip := range ips {
		if t.prefix.Contains(ip) {
			if t.realPoolIPs == nil {
				t.realPoolIPs = make(map[netip.Addr]bool)
			}
			t.realPoolIPs[ip] = true
		}
		names := t.realNames[ip]
		if names == nil {
			names = make(map[string]time.Time)
			t.realNames[ip] = names
		}
		if _, exists := names[name]; !exists {
			t.realCount++
		}
		names[name] = now.Add(lifetime)
	}
	return true
}

// RealNames returns names recently resolved to ip for this guest.
func (t *Table) RealNames(ip netip.Addr) []string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	var out []string
	now := time.Now()
	for name, expires := range t.realNames[ip.Unmap()] {
		if expires.After(now) {
			out = append(out, name)
		}
	}
	return out
}
