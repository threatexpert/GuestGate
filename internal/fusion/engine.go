package fusion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"guestgate/internal/telemetry"

	"guestgate/internal/dnsrelay"
	"guestgate/internal/settings"
	"guestgate/internal/upstream"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type Config struct{ VM, Proxy, DNS, GuestMAC, LinkMAC, SharedPrefix, SharedRouter string }

type frameWire struct {
	io.ReadWriteCloser
	mu sync.Mutex
}

func (w *frameWire) send(frame []byte) error {
	msg := make([]byte, 2+len(frame))
	binary.BigEndian.PutUint16(msg, uint16(len(frame)))
	copy(msg[2:], frame)
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := io.Copy(w.ReadWriteCloser, bytes.NewReader(msg))
	return err
}

type proxyClient struct {
	ctx    context.Context
	client *upstream.Client
}

func checkRemote(addr netip.Addr) error {
	if !addr.IsValid() || !addr.Unmap().IsGlobalUnicast() {
		return errors.New("严格隔离禁止访问此地址")
	}
	_, addresses, err := localNetworks()
	if err != nil || addresses[addr.Unmap()] {
		return errors.New("严格隔离禁止访问宿主机地址")
	}
	return nil
}

func (p proxyClient) DialContext(ctx context.Context, m *metadata.Metadata) (net.Conn, error) {
	if err := checkRemote(m.DstIP); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 26*time.Second)
	defer cancel()
	return p.client.DialContext(ctx, "tcp", m.DestinationAddress())
}
func (p proxyClient) DialUDP(m *metadata.Metadata) (net.PacketConn, error) {
	if err := checkRemote(m.DstIP); err != nil {
		return nil, err
	}
	return p.client.DialPacket(p.ctx)
}

type dnsHandler struct {
	stack  *stack.Stack
	client *upstream.Client
	*tunnel.DeferredTCPHandler
	ctx   context.Context
	relay *dnsrelay.Relay
	slots chan struct{}
}

func (h *dnsHandler) HandleUDP(c adapter.UDPConn) {
	id := c.ID()
	ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok || checkRemote(ip) != nil {
		c.Close()
		return
	}
	if id.LocalPort != 53 {
		h.DeferredTCPHandler.HandleUDP(c)
		return
	}
	select {
	case h.slots <- struct{}{}:
	default:
		c.Close()
		return
	}
	go func() {
		defer func() { <-h.slots }()
		defer c.Close()
		stop := context.AfterFunc(h.ctx, func() { c.Close() })
		defer stop()
		ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
		if !ok {
			return
		}
		target := netip.AddrPortFrom(ip.Unmap(), 53)
		msg := make([]byte, 65535)
		for {
			c.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, from, err := c.ReadFrom(msg)
			if err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(h.ctx, 26*time.Second)
			reply, err := h.relay.Exchange(ctx, target, msg[:n])
			cancel()
			if err != nil {
				continue
			}
			if _, err = c.WriteTo(reply, from); err != nil {
				return
			}
		}
	}()
}

func localNetworks() (prefixes []netip.Prefix, addresses map[netip.Addr]bool, err error) {
	all, err := net.InterfaceAddrs()
	if err != nil {
		return nil, nil, err
	}
	addresses = make(map[netip.Addr]bool)
	for _, a := range all {
		p, e := netip.ParsePrefix(a.String())
		if e != nil {
			continue
		}
		addresses[p.Addr().Unmap()] = true
		if p.Addr().Is4() {
			prefixes = append(prefixes, p.Masked())
		}
	}
	return prefixes, addresses, nil
}

func chooseSubnet(vm string, dns netip.Addr, excludes []netip.Prefix) (netip.Prefix, error) {
	seed := sha256.Sum256([]byte(vm))
	offset := int(binary.BigEndian.Uint16(seed[:2]))
	for _, pool := range []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("10.0.0.0/8")} {
		count := 1 << (24 - pool.Bits())
		base := pool.Addr().As4()
		for i := 0; i < count; i++ {
			ip := base
			binary.BigEndian.PutUint32(ip[:], binary.BigEndian.Uint32(base[:])+uint32((offset+i)%count)*256)
			p := netip.PrefixFrom(netip.AddrFrom4(ip), 24)
			ok := !p.Contains(dns)
			for _, other := range excludes {
				if p.Overlaps(other) {
					ok = false
					break
				}
			}
			if ok {
				return p, nil
			}
		}
	}
	return netip.Prefix{}, errors.New("找不到可用的专用子网")
}

// Run serves the private Ethernet peer only. The caller owns the OS link and
// tears it down on EOF. This process never enables IP forwarding or NAT.
func Run(parent context.Context, cfg Config, wire io.ReadWriteCloser, routes []netip.Prefix, report func(string), commands <-chan Command, emit func(LiveEvent)) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	client, err := upstream.Parse(cfg.Proxy)
	if err != nil {
		return err
	}
	if cfg.DNS == "" {
		cfg.DNS = settings.DefaultDNS
	}
	dns, err := netip.ParseAddr(cfg.DNS)
	if err != nil || !dns.Is4() || !dns.IsGlobalUnicast() || dns == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return errors.New("DNS 必须是有效的 IPv4 地址")
	}
	cmac, err := net.ParseMAC(cfg.GuestMAC)
	if err != nil || len(cmac) != 6 {
		return errors.New("虚拟机网卡的 MAC 地址无效")
	}
	gmac, err := net.ParseMAC(cfg.LinkMAC)
	if err != nil || len(gmac) != 6 || bytes.Equal(cmac, gmac) {
		return errors.New("网关 MAC 无效")
	}
	prefixes, hosts, err := localNetworks()
	if err != nil {
		return err
	}
	if hosts[dns] {
		return errors.New("严格隔离模式不能使用宿主机 DNS 地址")
	}
	shared := cfg.SharedPrefix != ""
	var prefix netip.Prefix
	var gw, guestIP netip.Addr
	if shared {
		prefix, err = netip.ParsePrefix(cfg.SharedPrefix)
		var e error
		gw, e = netip.ParseAddr(cfg.SharedRouter)
		if err != nil || e != nil || !gw.Is4() || !prefix.Contains(gw) || prefix.Contains(dns) {
			return errors.New("共享网段配置无效")
		}
	} else {
		prefix, err = chooseSubnet(cfg.VM, dns, append(prefixes, routes...))
		if err != nil {
			return err
		}
		base := prefix.Addr().As4()
		base[3] = 2
		gw = netip.AddrFrom4(base)
		base[3] = 100
		guestIP = netip.AddrFrom4(base)
	}

	s := segment{cmac, gmac, guestIP, gw, dns, prefix}
	w := &frameWire{ReadWriteCloser: wire}
	stopIO := context.AfterFunc(ctx, func() { wire.Close() })
	defer func() { stopIO(); wire.Close() }()
	live := &liveRoute{emit: emit, stats: telemetry.SessionStats{Server: client.Display(), DNS: dns.String()}, sample: telemetry.Sample{At: time.Now()}}
	live.f, err = newForwarding(ctx, client, func(data []byte) error {
		if err := w.send(s.ethernet(s.clientMAC, 0x0800, data)); err != nil {
			return err
		}
		live.down.Add(uint64(len(data)))
		return nil
	})
	if err != nil {
		return err
	}
	defer func() { live.f.close() }()
	live.f.transmit(cancel)
	// Keep control requests responsive even when a guest has no traffic.
	frames := make(chan []byte, 32)
	readErr := make(chan error, 1)
	go func() { readErr <- readFrames(ctx, w, frames) }()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	online := false
	clientLabel := s.client.String()
	if shared {
		clientLabel = "DHCP"
	}
	report("READY " + gw.String() + " " + clientLabel + " " + dns.String())
	var firstLease sync.Once
	var hostExpiry time.Time
	for {
		var f []byte
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-readErr:
			return err
		case now := <-tick.C:
			if online {
				live.stats.Sample(&live.sample, now, live.up, live.down.Load())
				live.publish()
			}
			continue
		case health := <-live.probe:
			live.probe = nil
			live.stats.Health = health
			live.stats.Probing = false
			live.publish()
			continue
		case c := <-commands:
			if err := live.command(ctx, c, dns, cancel); err != nil {
				return err
			}
			continue
		case f = <-frames:
		}
		if !bytes.Equal(f[6:12], s.clientMAC) {
			continue
		}
		switch binary.BigEndian.Uint16(f[12:14]) {
		case 0x0806:
			if reply := s.arp(f[14:]); reply != nil {
				if err = w.send(reply); err != nil {
					return err
				}
			}
		case 0x0800:
			p := f[14:]
			if len(p) < 20 || p[0]>>4 != 4 {
				continue
			}
			ihl := int(p[0]&15) * 4
			total := int(binary.BigEndian.Uint16(p[2:4]))
			if ihl < 20 || total < ihl || total > len(p) {
				continue
			}
			p = p[:total]
			if !shared && p[9] == 17 && binary.BigEndian.Uint16(p[6:8])&0x3fff == 0 && total >= ihl+8 && binary.BigEndian.Uint16(p[ihl:]) == 68 && binary.BigEndian.Uint16(p[ihl+2:]) == 67 {
				length := int(binary.BigEndian.Uint16(p[ihl+4:]))
				if length < 8 || length > total-ihl {
					continue
				}
				reply, leased := s.dhcp(p[ihl+8 : ihl+length])
				if reply != nil {
					if err = w.send(reply); err != nil {
						return err
					}
				}
				if leased {
					firstLease.Do(func() { report("LEASE " + s.client.String()) })
				}
				continue
			}
			if !bytes.Equal(f[:6], s.gatewayMAC) || (!shared && !bytes.Equal(p[12:16], s.client.AsSlice())) || (shared && !prefix.Contains(netip.AddrFrom4([4]byte(p[12:16])))) || (p[9] != 6 && p[9] != 17) {
				continue
			}
			dst := netip.AddrFrom4([4]byte(p[16:20]))
			if !dst.IsGlobalUnicast() || prefix.Contains(dst) || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
				continue
			}
			if time.Now().After(hostExpiry) {
				_, hosts, err = localNetworks()
				if err != nil {
					return fmt.Errorf("无法核对宿主机地址: %w", err)
				}
				hostExpiry = time.Now().Add(time.Second)
			}
			if hosts[dst] {
				continue
			}
			if !online {
				online = true
				report("ONLINE")
				live.startProbe(dns)
			}
			live.up += uint64(len(p))
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
			live.f.link.InjectInbound(header.IPv4ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}
}

func readFrames(ctx context.Context, r io.Reader, frames chan<- []byte) error {
	for {
		var n uint16
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			return err
		}
		if n < 14 || n > 1518 {
			return errors.New("虚拟网卡返回无效帧长度")
		}
		f := make([]byte, n)
		if _, err := io.ReadFull(r, f); err != nil {
			return err
		}
		select {
		case frames <- f:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
