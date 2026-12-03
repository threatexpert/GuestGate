// Package guestipv6 provides IPv6 addressing and neighbor discovery on the
// virtual Ethernet link. FlowRelay handles the proxied transport flows.
package guestipv6

import (
	"crypto/sha256"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const (
	EtherType = 0x86dd

	routerLifetime  = 90
	advertInterval  = 30 * time.Second
	initialInterval = 3 * time.Second
)

// send delivers packets in Ethernet unicast frames addressed to this guest.
// mac returns the link's gateway MAC, which may be selected during setup.
type Router struct {
	mac    func() net.HardwareAddr
	send   func([]byte) error
	local  tcpip.Address
	prefix netip.Prefix

	mu      sync.Mutex
	guest   tcpip.Address
	active  bool
	initial int
	nextRA  time.Time
}

func New(identity string, mac func() net.HardwareAddr, send func([]byte) error) *Router {
	hash := sha256.Sum256([]byte(identity))
	prefix := [16]byte{0xfd}
	copy(prefix[1:8], hash[:7])
	local := [16]byte{0xfe, 0x80}
	copy(local[8:], hash[8:16])
	local[8] &^= 2 // Locally assigned interface identifier.
	return &Router{
		mac: mac, send: send, local: tcpip.AddrFrom16(local),
		prefix: netip.PrefixFrom(netip.AddrFrom16(prefix), 64),
		guest:  header.IPv6AllNodesMulticastAddress,
	}
}

func (r *Router) SetActive(active bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active == active {
		return nil
	}
	r.active = active
	if active {
		r.initial = 2
		r.nextRA = time.Now().Add(initialInterval)
	}
	return r.advertise()
}

// Refresh renews the guest's default route without probing the upstream.
func (r *Router) Refresh(now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.active || now.Before(r.nextRA) {
		return nil
	}
	r.nextRA = now.Add(advertInterval)
	if r.initial > 0 {
		r.initial--
	}
	if r.initial > 0 {
		r.nextRA = now.Add(initialInterval)
	}
	return r.advertise()
}

// Receive consumes local IPv6 control messages and returns a trimmed IP
// packet for FlowRelay when this guest is allowed to use the upstream.
// The caller has already verified the Ethernet source MAC.
func (r *Router) Receive(packet []byte, forGateway bool) ([]byte, error) {
	ip := header.IPv6(packet)
	if !ip.IsValid(len(packet)) {
		return nil, nil
	}
	ip = ip[:header.IPv6MinimumSize+int(ip.PayloadLength())]
	r.mu.Lock()
	defer r.mu.Unlock()
	if ip.TransportProtocol() == header.ICMPv6ProtocolNumber {
		return nil, r.neighborDiscovery(ip)
	}
	src := netip.AddrFrom16(ip.SourceAddress().As16())
	dst := netip.AddrFrom16(ip.DestinationAddress().As16())
	if !r.active || !forGateway || !r.prefix.Contains(src) || !dst.IsGlobalUnicast() ||
		dst.Is4In6() || r.prefix.Contains(dst) {
		return nil, nil
	}
	// FlowRelay/gVisor parses extension headers and reassembles fragments.
	return ip, nil
}

func (r *Router) neighborDiscovery(ip header.IPv6) error {
	body := header.ICMPv6(ip.Payload())
	if len(body) < header.ICMPv6HeaderSize || body.Code() != 0 || ip.HopLimit() != 255 {
		return nil
	}
	src, dst := ip.SourceAddress(), ip.DestinationAddress()
	if body.Checksum() != header.ICMPv6Checksum(header.ICMPv6ChecksumParams{Header: body, Src: src, Dst: dst}) {
		return nil
	}
	linkLocal := netip.AddrFrom16(src.As16()).IsLinkLocalUnicast()
	switch body.Type() {
	case header.ICMPv6RouterSolicit:
		if len(body) < header.ICMPv6MinimumSize || (!linkLocal && src != header.IPv6Any) ||
			(dst != r.local && dst != header.IPv6AllRoutersLinkLocalMulticastAddress) {
			return nil
		}
		if linkLocal {
			r.guest = src
		}
		// The next scheduled advertisement can use the learned address.
		// Avoid a burst when the guest repeats its solicitation.
		if soon := time.Now().Add(initialInterval); r.active && r.nextRA.After(soon) {
			r.nextRA = soon
		}
	case header.ICMPv6NeighborSolicit:
		if len(body) < header.ICMPv6NeighborSolicitMinimumSize {
			return nil
		}
		target := header.NDPNeighborSolicit(body.MessageBody()).TargetAddress()
		if dst != target && dst != header.SolicitedNodeAddr(target) {
			return nil
		}
		if source := netip.AddrFrom16(src.As16()); !linkLocal && !source.IsUnspecified() && !r.prefix.Contains(source) {
			return nil
		}
		// Remember the guest's tentative link-local address during DAD.
		if src == header.IPv6Any && dst != target && target != r.local && netip.AddrFrom16(target.As16()).IsLinkLocalUnicast() &&
			r.guest == header.IPv6AllNodesMulticastAddress {
			r.guest = target
		}
		if !r.active || target != r.local {
			return nil
		}
		if linkLocal {
			r.guest = src
		}
		return r.neighborAdvert(src)
	}
	return nil
}

func (r *Router) advertise() error {
	options := header.NDPOptionsSerializer{header.NDPSourceLinkLayerAddressOption(r.mac())}
	// RFC 4861 RA fixed header and RFC 4862 autonomous /64 prefix.
	prefix := make(header.NDPPrefixInformation, 30)
	prefix[0], prefix[1] = 64, 0x40 // Autonomous; do not advertise an on-link subnet.
	address := r.prefix.Addr().As16()
	copy(prefix[14:], address[:])
	body := make(header.ICMPv6, header.ICMPv6HeaderSize+header.NDPRAMinimumSize)
	body.SetType(header.ICMPv6RouterAdvert)
	body[4] = 64
	if r.active {
		binary.BigEndian.PutUint16(body[6:8], routerLifetime)
		binary.BigEndian.PutUint32(prefix[2:6], 600)
		binary.BigEndian.PutUint32(prefix[6:10], 300)
	}
	options = append(options, prefix)
	return r.writeControl(r.guest, body, options)
}

func (r *Router) neighborAdvert(dst tcpip.Address) error {
	solicited := dst != header.IPv6Any
	if !solicited {
		dst = header.IPv6AllNodesMulticastAddress
	}
	body := make(header.ICMPv6, header.ICMPv6NeighborAdvertMinimumSize)
	body.SetType(header.ICMPv6NeighborAdvert)
	advert := header.NDPNeighborAdvert(body.MessageBody())
	advert.SetRouterFlag(true)
	advert.SetSolicitedFlag(solicited)
	advert.SetOverrideFlag(true)
	advert.SetTargetAddress(r.local)
	return r.writeControl(dst, body, header.NDPOptionsSerializer{header.NDPTargetLinkLayerAddressOption(r.mac())})
}

func (r *Router) writeControl(dst tcpip.Address, body header.ICMPv6, options header.NDPOptionsSerializer) error {
	packet := make([]byte, header.IPv6MinimumSize+len(body)+options.Length())
	ip := header.IPv6(packet)
	ip.Encode(&header.IPv6Fields{
		SrcAddr: r.local, DstAddr: dst, HopLimit: 255,
		PayloadLength: uint16(len(packet) - header.IPv6MinimumSize), TransportProtocol: header.ICMPv6ProtocolNumber,
	})
	payload := header.ICMPv6(ip.Payload())
	copy(payload, body)
	header.NDPOptions(payload[len(body):]).Serialize(options)
	payload.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{Header: payload, Src: r.local, Dst: dst}))
	return r.send(packet)
}
