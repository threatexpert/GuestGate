// Package fakeip maps a guest's synthetic IPv4 answers back to proxy domain targets.
package fakeip

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type Table struct {
	*addressPool
	onlyDomains  func(string) bool
	blockDomain  func(string) bool
	directDomain func(string) bool
	onlyMapped   bool
}

// DNS policy views share the session's mappings, including addresses already
// handed to guests under an earlier policy.
type addressPool struct {
	prefix    netip.Prefix
	mu        sync.RWMutex
	names     map[netip.Addr]string
	addresses map[string]netip.Addr
	nextFree  uint16
	realNames map[netip.Addr]map[string]time.Time
	realCount int
	lastSweep time.Time
	// Host resolvers can themselves use this pool (for example a host VPN).
	realPoolIPs map[netip.Addr]bool
}

// Use a benchmark prefix outside the guest LAN and its configured resolver.
func New(subnet netip.Prefix, dns netip.Addr) *Table {
	pool := &addressPool{names: make(map[netip.Addr]string), addresses: make(map[string]netip.Addr)}
	for _, block := range []string{"198.18.0.0/16", "198.19.0.0/16"} {
		prefix := netip.MustParsePrefix(block)
		if !prefix.Overlaps(subnet) && !prefix.Contains(dns) {
			pool.prefix = prefix
			break
		}
	}
	return &Table{addressPool: pool}
}

func (t *Table) WithPolicy(only, block, direct func(string) bool, onlyMapped bool) (*Table, error) {
	if !onlyMapped && !t.prefix.IsValid() {
		return nil, errors.New("FakeIP 地址池与虚拟机网段或 DNS 地址冲突")
	}
	return &Table{addressPool: t.addressPool, onlyDomains: only, blockDomain: block, directDomain: direct, onlyMapped: onlyMapped}, nil
}

func (t *Table) Contains(ip netip.Addr) bool {
	ip = ip.Unmap()
	if t == nil || !t.prefix.Contains(ip) {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return !t.realPoolIPs[ip] && (!t.onlyMapped || t.names[ip] != "")
}

// Target preserves literal destinations outside the reserved pool. An unknown
// synthetic IP must never be sent upstream as if it were a real address.
func (t *Table) Target(peer netip.AddrPort) (string, error) {
	ip := peer.Addr().Unmap()
	if !t.Contains(ip) {
		return peer.String(), nil
	}
	t.mu.RLock()
	name := t.names[ip]
	t.mu.RUnlock()
	if name == "" {
		return "", errors.New("FakeIP 映射已失效，请重新解析域名")
	}
	return net.JoinHostPort(name, strconv.Itoa(int(peer.Port()))), nil
}

func (t *Table) assign(name string) (netip.Addr, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ip, ok := t.addresses[name]; ok {
		return ip, true
	}
	const capacity = 65534
	if !t.prefix.IsValid() || len(t.names)+len(t.realPoolIPs) >= capacity {
		return netip.Addr{}, false
	}
	h := fnv.New32a()
	h.Write([]byte(name))
	base := t.prefix.Addr().As4()
	binary.BigEndian.PutUint16(base[2:], uint16(1+h.Sum32()%capacity))
	ip := netip.AddrFrom4(base)
	// Keep common names stable across starts. On collisions scan only slots
	// not yet checked; addresses are never recycled within a session.
	for t.names[ip] != "" || t.realPoolIPs[ip] {
		t.nextFree = t.nextFree%capacity + 1
		binary.BigEndian.PutUint16(base[2:], t.nextFree)
		ip = netip.AddrFrom4(base)
	}
	t.addresses[name], t.names[ip] = ip, name
	return ip, true
}

// Answer returns NODATA for blocked names, and synthesizes ordinary A/AAAA
// answers for eligible names. Other questions use the DNS relay.
func (t *Table) Answer(ctx context.Context, query []byte, tcp bool) ([]byte, bool) {
	if t == nil || len(query) < 12 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return nil, false
	}
	var msg dnsmessage.Message
	if msg.Unpack(query) != nil || msg.Response || msg.OpCode != 0 || msg.Truncated || len(msg.Answers)+len(msg.Authorities) != 0 {
		return nil, false
	}
	q := msg.Questions[0]
	if q.Class != dnsmessage.ClassINET {
		return nil, false
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: msg.ID, Response: true, RecursionDesired: msg.RecursionDesired, RecursionAvailable: true, CheckingDisabled: msg.CheckingDisabled}, Questions: msg.Questions}
	if t.blockDomain != nil && t.blockDomain(name) {
		data, err := reply.Pack()
		return data, err == nil
	}
	if t.directDomain != nil && t.directDomain(name) {
		switch q.Type {
		case dnsmessage.TypeA, dnsmessage.TypeAAAA:
			// Full FakeIP answers these through the shared synthetic path below.
			if t.onlyDomains != nil {
				return t.hostAnswer(ctx, name, msg, reply, tcp, net.DefaultResolver.LookupNetIP)
			}
		case 64, 65: // IP hints would bypass the selected A/AAAA policy.
			data, err := reply.Pack()
			return data, err == nil
		}
	}
	if msg.AuthenticData || len(msg.Additionals) > 1 {
		return nil, false
	}
	for _, extra := range msg.Additionals {
		opt, ok := extra.Body.(*dnsmessage.OPTResource)
		if !ok || len(opt.Options) != 0 || extra.Header.Name.String() != "." || extra.Header.TTL != 0 {
			return nil, false
		}
	}
	if q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA {
		return nil, false
	}
	if t.onlyDomains != nil && !t.onlyDomains(name) {
		return nil, false
	}
	if len(name) == 0 || len(name) > 253 || net.ParseIP(name) != nil {
		return nil, false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return nil, false
		}
	}
	reply.Additionals = msg.Additionals
	if q.Type == dnsmessage.TypeA {
		ip, ok := t.assign(name)
		if !ok {
			reply.RCode = dnsmessage.RCodeServerFailure
			data, err := reply.Pack()
			return data, err == nil
		}
		reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 0}, Body: &dnsmessage.AResource{A: ip.As4()}}}
	}
	data, err := reply.Pack()
	return data, err == nil
}
