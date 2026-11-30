// Package fakeip maps a guest's synthetic IPv4 answers back to proxy domain targets.
package fakeip

import (
	"encoding/binary"
	"errors"
	"hash/fnv"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"
)

type Table struct {
	prefix    netip.Prefix
	mu        sync.RWMutex
	names     map[netip.Addr]string
	addresses map[string]netip.Addr
	nextFree  uint16
}

// Use a benchmark prefix outside the guest LAN and its configured resolver.
func New(enabled bool, subnet netip.Prefix, dns netip.Addr) (*Table, error) {
	if !enabled {
		return nil, nil
	}
	for _, block := range []string{"198.18.0.0/16", "198.19.0.0/16"} {
		prefix := netip.MustParsePrefix(block)
		if !prefix.Overlaps(subnet) && !prefix.Contains(dns) {
			return &Table{prefix: prefix, names: make(map[netip.Addr]string), addresses: make(map[string]netip.Addr)}, nil
		}
	}
	return nil, errors.New("FakeIP 地址池与虚拟机网段或 DNS 地址冲突")
}

func (t *Table) Contains(ip netip.Addr) bool { return t != nil && t.prefix.Contains(ip.Unmap()) }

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
	if len(t.names) == capacity {
		return netip.Addr{}, false
	}
	h := fnv.New32a()
	h.Write([]byte(name))
	base := t.prefix.Addr().As4()
	binary.BigEndian.PutUint16(base[2:], uint16(1+h.Sum32()%capacity))
	ip := netip.AddrFrom4(base)
	// Keep common names stable across starts. On collisions scan only slots
	// not yet checked; addresses are never recycled within a session.
	for t.names[ip] != "" {
		t.nextFree++
		binary.BigEndian.PutUint16(base[2:], t.nextFree)
		ip = netip.AddrFrom4(base)
	}
	t.addresses[name], t.names[ip] = ip, name
	return ip, true
}

// Answer handles ordinary IN A/AAAA questions. Pass signed, DNSSEC-aware,
// non-hostname and other record queries through the existing DNS relay.
func (t *Table) Answer(query []byte) ([]byte, bool) {
	if t == nil || len(query) < 12 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return nil, false
	}
	var msg dnsmessage.Message
	if msg.Unpack(query) != nil || msg.Response || msg.OpCode != 0 || msg.Truncated || msg.AuthenticData || len(msg.Answers)+len(msg.Authorities) != 0 {
		return nil, false
	}
	if len(msg.Additionals) > 1 {
		return nil, false
	}
	for _, extra := range msg.Additionals {
		opt, ok := extra.Body.(*dnsmessage.OPTResource)
		if !ok || len(opt.Options) != 0 || extra.Header.Name.String() != "." || extra.Header.TTL != 0 {
			return nil, false
		}
	}
	q := msg.Questions[0]
	if q.Class != dnsmessage.ClassINET || (q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA) {
		return nil, false
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	if len(name) == 0 || len(name) > 253 || net.ParseIP(name) != nil {
		return nil, false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return nil, false
		}
	}
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: msg.ID, Response: true, RecursionDesired: msg.RecursionDesired, RecursionAvailable: true, CheckingDisabled: msg.CheckingDisabled}, Questions: msg.Questions, Additionals: msg.Additionals}
	if q.Type == dnsmessage.TypeA {
		ip, ok := t.assign(name)
		if !ok {
			return nil, false
		}
		reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 0}, Body: &dnsmessage.AResource{A: ip.As4()}}}
	}
	data, err := reply.Pack()
	return data, err == nil
}
