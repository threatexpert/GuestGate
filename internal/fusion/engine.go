package fusion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"guestgate/internal/traffic"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"guestgate/internal/filebridge"
	"guestgate/internal/guestipv6"
	"guestgate/internal/portmap"
	"guestgate/internal/routing"
	"guestgate/internal/settings"
	"guestgate/internal/telemetry"
	"guestgate/internal/upstream"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type Config struct {
	AppProxy                                                      routing.AppProxy
	RouteRules                                                    string
	PortMappings                                                  string
	VM, Proxy, DNS, GuestMAC, LinkMAC, SharedPrefix, SharedRouter string
	FakeIP                                                        bool
	EnableIPv6                                                    bool
}

type frameWire struct {
	traffic *traffic.Meter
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
	if err == nil && len(frame) >= 14 {
		w.traffic.Observe(binary.BigEndian.Uint16(frame[12:14]), frame[14:], false)
	}
	return err
}

func localNetworks() ([]netip.Prefix, error) {
	all, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var prefixes []netip.Prefix
	for _, a := range all {
		p, e := netip.ParsePrefix(a.String())
		if e != nil {
			continue
		}
		if p.Addr().Is4() {
			prefixes = append(prefixes, p.Masked())
		}
	}
	return prefixes, nil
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
	mappings, err := portmap.Parse(cfg.PortMappings)
	if err != nil {
		return err
	}
	client, err := upstream.Parse(cfg.Proxy)
	if err != nil {
		return err
	}
	rules, err := routing.Parse(cfg.RouteRules)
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
		prefixes, err := localNetworks()
		if err != nil {
			return err
		}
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

	err = client.ConfigureMode(rules, cfg.FakeIP, cfg.AppProxy, prefix, dns)
	if err != nil {
		return err
	}
	s := segment{cmac, gmac, guestIP, gw, dns, prefix}
	client.Traffic = new(traffic.Meter)
	w := &frameWire{ReadWriteCloser: wire, traffic: client.Traffic}
	stopIO := context.AfterFunc(ctx, func() { wire.Close() })
	defer func() { stopIO(); wire.Close() }()
	live := &liveRoute{emit: emit, stats: telemetry.SessionStats{Server: client.Display(), DNS: dns.String()}, sample: telemetry.Sample{At: time.Now()}}
	live.stats.AppEndpoint = client.Routes().AppEndpoint()
	if cfg.EnableIPv6 {
		live.ipv6 = guestipv6.New(cfg.VM+"\x00"+cmac.String(), func() net.HardwareAddr { return gmac },
			func(packet []byte) error { return w.send(s.ethernet(s.clientMAC, guestipv6.EtherType, packet)) })
	}
	live.f, err = newForwarding(ctx, client, gw, func(data []byte, kind uint16) error {
		if err := w.send(s.ethernet(s.clientMAC, kind, data)); err != nil {
			return err
		}
		live.down.Add(uint64(len(data)))
		return nil
	}, cfg.EnableIPv6)
	if err != nil {
		return err
	}
	live.f.apps.CertificateLog = func(message string) { emit(LiveEvent{PKI: message}) }
	defer func() {
		// Interrupt a blocked Ethernet write before waiting for the transmitter.
		cancel()
		live.f.close(false)
	}()
	bindMappings := func(peer netip.Addr) error {
		if !portmap.Peer(prefix, gw, peer) {
			return nil
		}
		guestIP = peer
		return mappings.Bind(ctx, live.f.session, gw, peer)
	}
	if err := bindMappings(guestIP); err != nil {
		return err
	}
	live.f.transmit(cancel)
	// Keep control requests responsive even when a guest has no traffic.
	frames := make(chan []byte, 32)
	readErr := make(chan error, 1)
	go func() { readErr <- readFrames(ctx, w, frames) }()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	online := false
	markOnline := func() {
		if !online {
			online = true
			report("ONLINE")
			live.startProbe(dns)
		}
	}
	clientLabel := s.client.String()
	if shared {
		clientLabel = "DHCP"
	}
	report("READY " + gw.String() + " " + clientLabel + " " + dns.String())
	live.startIPv6Probe()
	var firstLease sync.Once
	for {
		var f []byte
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-readErr:
			return err
		case now := <-tick.C:
			if live.ipv6 != nil {
				if err := live.ipv6.Refresh(now); err != nil {
					return err
				}
			}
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
		case ok := <-live.v6Probe:
			live.v6Probe = nil
			if err := live.ipv6.SetActive(ok); err != nil {
				return err
			}
			live.stats.IPv6 = "error"
			if ok {
				live.stats.IPv6 = "ok"
			}
			live.publish()
			continue
		case c := <-commands:
			if c.Action == "file-manager" {
				if shared {
					emit(LiveEvent{ID: c.ID, Error: "文件管理需要专用隔离网络"})
					continue
				}
				live.f.files.Dispatch(live.f.ctx, gw, c.File, func(r filebridge.Result, err error) {
					if err != nil {
						emit(LiveEvent{ID: c.ID, Error: err.Error()})
						return
					}
					emit(LiveEvent{ID: c.ID, File: &r})
				})
				continue
			}
			if c.Action == "port-mappings" {
				event := LiveEvent{ID: c.ID}
				if err := mappings.Update(ctx, c.PortMappings, live.f.session, gw, guestIP); err != nil {
					event.Error = err.Error()
				}
				emit(event)
				continue
			}
			old := live.f
			if err := live.command(ctx, c, dns, cancel); err != nil {
				return err
			}
			if old != live.f {
				if err := bindMappings(guestIP); err != nil {
					return err
				}
			}
			continue
		case f = <-frames:
		}
		if !bytes.Equal(f[6:12], s.clientMAC) {
			if bytes.Equal(f[:6], s.clientMAC) && !bytes.Equal(f[6:12], s.gatewayMAC) {
				w.traffic.Observe(binary.BigEndian.Uint16(f[12:14]), f[14:], false)
			}
			continue
		}
		w.traffic.Observe(binary.BigEndian.Uint16(f[12:14]), f[14:], true)
		switch binary.BigEndian.Uint16(f[12:14]) {
		case 0x0806:
			if reply := s.arp(f[14:]); reply != nil {
				if shared {
					if err := bindMappings(netip.AddrFrom4([4]byte(f[28:32]))); err != nil {
						return err
					}
				}
				if err = w.send(reply); err != nil {
					return err
				}
			}
		case guestipv6.EtherType:
			if live.ipv6 == nil {
				continue
			}
			packet, err := live.ipv6.Receive(f[14:], bytes.Equal(f[:6], gmac))
			if err != nil {
				return err
			}
			if packet != nil {
				markOnline()
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
				live.f.link.InjectInbound(header.IPv6ProtocolNumber, pkt)
				pkt.DecRef()
				live.up += uint64(len(packet))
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
			src := netip.AddrFrom4([4]byte(p[12:16]))
			if shared && src != guestIP {
				if err := bindMappings(src); err != nil {
					return err
				}
			}
			toGateway := dst == gw && src == guestIP
			if !dst.IsGlobalUnicast() || (prefix.Contains(dst) && !toGateway) || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
				continue
			}
			markOnline()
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
