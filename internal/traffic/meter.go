// Package traffic accounts for IP bytes at a single VM's network interface.
package traffic

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type tuple struct {
	guest, peer netip.AddrPort
	proto       byte
}
type counters struct {
	proxyHost   string
	up, down    uint64
	first, last int64
}
type fragment struct {
	src, dst netip.Addr
	id       uint32
	proto    byte
}
type ports struct {
	src, dst uint16
	expires  int64
	protocol byte
}
type Meter struct {
	nextFragmentSweep int64
	mu                sync.Mutex
	flows             map[tuple]counters
	names             map[netip.Addr]string
	fragments         map[fragment]ports
	omitted           uint64
	namesFull         bool
}

const maxFlows = 131072

// Observe receives one IP packet at the guest link, before any proxy encapsulation.
func (m *Meter) Observe(kind uint16, p []byte, upload bool) {
	if m == nil {
		return
	}
	var src, dst netip.Addr
	var proto byte
	var frag fragment
	var fragmented, later bool
	var n, off int
	switch kind {
	case 0x0800:
		if len(p) < 20 || p[0]>>4 != 4 {
			return
		}
		off = int(p[0]&15) * 4
		n = int(binary.BigEndian.Uint16(p[2:4]))
		if off < 20 || n < off || n > len(p) {
			return
		}
		src = netip.AddrFrom4([4]byte(p[12:16]))
		dst = netip.AddrFrom4([4]byte(p[16:20]))
		proto = p[9]
		flags := binary.BigEndian.Uint16(p[6:8])
		fragmented = flags&0x3fff != 0
		later = flags&0x1fff != 0
		if fragmented {
			frag = fragment{src, dst, uint32(binary.BigEndian.Uint16(p[4:6])), proto}
		}
	case 0x86dd:
		if len(p) < 40 || p[0]>>4 != 6 {
			return
		}
		n = 40 + int(binary.BigEndian.Uint16(p[4:6]))
		if n > len(p) {
			return
		}
		src = netip.AddrFrom16([16]byte(p[8:24]))
		dst = netip.AddrFrom16([16]byte(p[24:40]))
		proto = p[6]
		off = 40
		for !later && (proto == 0 || proto == 43 || proto == 60 || proto == 51 || proto == 44) {
			if off+2 > n {
				return
			}
			size := (int(p[off+1]) + 1) * 8
			if proto == 51 {
				size = (int(p[off+1]) + 2) * 4
			}
			if proto == 44 {
				if off+8 > n {
					return
				}
				size = 8
				fragmented = true
				later = binary.BigEndian.Uint16(p[off+2:])&0xfff8 != 0
				frag = fragment{src, dst, binary.BigEndian.Uint32(p[off+4:]), p[off]}
			}
			proto = p[off]
			off += size
			if off > n {
				return
			}
		}
	default:
		return
	}
	var sport, dport uint16
	if !later && (proto == 6 || proto == 17 || proto == 132 || proto == 33) && off+4 <= n {
		sport = binary.BigEndian.Uint16(p[off:])
		dport = binary.BigEndian.Uint16(p[off+2:])
	}
	now := time.Now().UnixMilli()
	m.mu.Lock()
	defer m.mu.Unlock()
	if fragmented {
		if later {
			if v, ok := m.fragments[frag]; ok && v.expires > now {
				sport, dport = v.src, v.dst
				proto = v.protocol
			}
		} else {
			if m.fragments == nil {
				m.fragments = make(map[fragment]ports)
			}
			if len(m.fragments) >= 4096 && now >= m.nextFragmentSweep {
				m.nextFragmentSweep = now + 1000
				for k, v := range m.fragments {
					if v.expires <= now {
						delete(m.fragments, k)
					}
				}
			}
			if len(m.fragments) < 4096 {
				m.fragments[frag] = ports{sport, dport, now + 60000, proto}
			}
		}
	}
	k := tuple{netip.AddrPortFrom(src, sport), netip.AddrPortFrom(dst, dport), proto}
	if !upload {
		k.guest, k.peer = k.peer, k.guest
	}
	if m.flows == nil {
		m.flows = make(map[tuple]counters)
	}
	c, ok := m.flows[k]
	if !ok {
		if len(m.flows) >= maxFlows {
			m.omitted += uint64(n)
			return
		}
		c.first = now
	}
	if upload {
		c.up += uint64(n)
	} else {
		c.down += uint64(n)
	}
	c.last = now
	m.flows[k] = c
}

// ProxyTarget annotates the existing wire tuple without counting its bytes
// twice. A shared tuple with multiple destinations stays under the gateway.
func (m *Meter) ProxyTarget(guest, gateway netip.AddrPort, proto byte, target string) {
	if m == nil {
		return
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	key := tuple{guest, gateway, proto}
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.flows[key]
	if !ok || c.proxyHost == host || c.proxyHost == "*" {
		return
	}
	if c.proxyHost != "" {
		host = "*"
	}
	c.proxyHost = host
	m.flows[key] = c
}

// DNS records only addresses reachable from the question through its answer
// CNAME chain. Ignore unrelated glue and retain one observed name per address.
func (m *Meter) DNS(wire []byte) {
	if m == nil {
		return
	}
	var msg dnsmessage.Message
	if msg.Unpack(wire) != nil || !msg.Response || msg.Truncated || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Questions) != 1 {
		return
	}
	q := msg.Questions[0]
	if q.Class != dnsmessage.ClassINET {
		return
	}
	norm := func(n dnsmessage.Name) string { return strings.ToLower(strings.TrimSuffix(n.String(), ".")) }
	name := norm(q.Name)
	if !validName(name) {
		return
	}
	aliases := map[string]string{}
	for _, rr := range msg.Answers {
		if c, ok := rr.Body.(*dnsmessage.CNAMEResource); ok && rr.Header.Class == dnsmessage.ClassINET {
			aliases[norm(rr.Header.Name)] = norm(c.CNAME)
		}
	}
	chain := map[string]bool{}
	for current := name; current != "" && !chain[current]; current = aliases[current] {
		chain[current] = true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rr := range msg.Answers {
		if rr.Header.Class != dnsmessage.ClassINET || !chain[norm(rr.Header.Name)] {
			continue
		}
		var ip netip.Addr
		switch v := rr.Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(v.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(v.AAAA)
		default:
			continue
		}
		if m.names == nil {
			m.names = make(map[netip.Addr]string)
		}
		if m.names[ip] == "" {
			if len(m.names) >= maxFlows {
				m.namesFull = true
				continue
			}
			m.names[ip] = name
		}
	}
}
