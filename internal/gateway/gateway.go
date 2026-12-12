package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"guestgate/internal/telemetry"
	"guestgate/internal/traffic"
	"net"
	"net/netip"
	"net/rpc"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/threatexpert/flowrelay"
	"github.com/threatexpert/flowrelay/core/adapter"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"guestgate/internal/appproxy"
	"guestgate/internal/capture"
	"guestgate/internal/dnsrelay"
	"guestgate/internal/filebridge"
	"guestgate/internal/guestipv6"
	"guestgate/internal/portmap"
	"guestgate/internal/routing"
	"guestgate/internal/upstream"
	"guestgate/internal/vmnet"
)

const proxyTCPTimeout = 26 * time.Second

type gatewayHandler struct {
	apps        appproxy.Server
	files       filebridge.Bridge
	session     *flowrelay.Session
	gateway     *gateway
	crlSlots    chan struct{}
	serveCRL    func(net.Conn)
	flows       sync.WaitGroup
	flowMu      sync.Mutex
	closing     bool
	intercepted int
	drainingCA  *capture.Recorder
	activity    *activityBatch

	localTCPError atomic.Pointer[string]
	dialer        *upstream.Client
	dns           *dnsrelay.Relay
	ctx           context.Context
}

// Identifies a gateway-local connection so its bytes bypass TLS capture.
type virtualConnection struct{ net.Conn }

func (h *gatewayHandler) isGateway(ip netip.Addr) bool {
	return h.gateway != nil && h.gateway.ip == ip
}

func (h *gatewayHandler) dialCRL(serve func(net.Conn)) (net.Conn, error) {
	select {
	case h.crlSlots <- struct{}{}:
	default:
		return nil, errors.New("网关 CRL 请求过多")
	}
	client, server := net.Pipe()
	if !h.launch(func() {
		defer func() { <-h.crlSlots }()
		stop := context.AfterFunc(h.ctx, func() { server.Close() })
		defer stop()
		serve(server)
	}) {
		<-h.crlSlots
		client.Close()
		server.Close()
		return nil, net.ErrClosed
	}
	return virtualConnection{client}, nil
}

func (h *gatewayHandler) DialTCP(ctx context.Context, src, peer netip.AddrPort) (net.Conn, error) {
	// The deferred forwarder creates the guest endpoint only after this returns.
	// Both SOCKS5 and HTTP dialers wait for the upstream CONNECT reply.
	if !peer.IsValid() {
		return nil, errors.New("无效的目的地址")
	}
	if h.isGateway(peer.Addr()) {
		if port := h.dialer.Routes().AppPort; port != 0 {
			if peer.Port() == port {
				return h.apps.Endpoint(src, peer), nil
			}
			if peer.Port() == 53 {
				return h.dns.OpenTCP(h.ctx, peer)
			}
		}
		if conn, matched, err := h.files.Dial(peer.Port()); matched {
			if err != nil {
				return nil, err
			}
			return virtualConnection{conn}, nil
		}
		if peer.Port() == 80 {
			if r := h.crlRecorder(); r != nil {
				return h.dialCRL(func(c net.Conn) {
					if r.ServeCRL(c) {
						h.activity.add("PKI", "已向客户机返回宿主机 CA 的签名吊销列表")
					}
				})
			}
			if h.serveCRL != nil {
				return h.dialCRL(h.serveCRL)
			}
		}
		return nil, errors.New("虚拟网关未开放此端口")
	}
	routes := h.dialer.Routes()
	if peer.Port() == 53 && !routes.FakeIPs.Contains(peer.Addr()) {
		return h.dns.OpenTCP(h.ctx, peer)
	}
	destination, err := routes.FakeIPs.Target(peer)
	if err != nil {
		return nil, err
	}
	if ep := h.apps.CertificateEndpoint(routes, src, peer, destination); ep != nil {
		return ep, nil
	}
	dialCtx, cancel := context.WithTimeout(ctx, proxyTCPTimeout)
	defer cancel()
	h.activity.add("TCP", destination+" · 请求连接")
	conn, err := h.dialer.DialGuestTCP(dialCtx, destination, src.String())
	if err != nil {
		detail := destination + " · " + err.Error()
		h.activity.add(failureKind(err), "TCP "+detail)
		if problem := localTCPDialProblem(err); problem != "" && h.dialer.Routes().Target(destination) == routing.Proxy {
			h.localTCPError.Store(&problem)
		}
		h.gateway.recording().Failed(destination, false, err)
	} else {
		if h.dialer.Routes().AppPort != 0 || h.dialer.Routes().Target(destination) == routing.Direct {
			h.activity.add("TCP", destination+" · 宿主机已直连")
		} else {
			h.activity.add("TCP", destination+" · 上游代理已连接")
		}
		h.localTCPError.Store(nil)
	}
	return conn, err
}

func (h *gatewayHandler) launch(f func()) bool {
	h.flowMu.Lock()
	defer h.flowMu.Unlock()
	if h.closing {
		return false
	}
	h.flows.Go(f)
	return true
}
func (h *gatewayHandler) stopFlows() {
	h.flowMu.Lock()
	h.closing = true
	h.flowMu.Unlock()
	h.flows.Wait()
}

// A TLS handshake already in flight may still need its issuer's CRL after
// recording stops. Keep that endpoint available until the captured flows drain.
func (h *gatewayHandler) crlRecorder() *capture.Recorder {
	h.flowMu.Lock()
	defer h.flowMu.Unlock()
	if r := h.gateway.recording(); r != nil {
		return r
	}
	return h.drainingCA
}

func (h *gatewayHandler) serveTCP(ctx context.Context, guest adapter.TCPConn, remote net.Conn) error {
	if endpoint, ok := remote.(*appproxy.Endpoint); ok {
		endpoint.Serve(ctx, guest)
		return nil
	}
	if tracked, ok := remote.(*upstream.GuestTCP); ok {
		// Bind this connection's endpoint so a later reuse of its tuple remains independent.
		tracked.BindAbort(guest.Abort)
		remote = tracked.Conn
	}
	if _, local := remote.(virtualConnection); local {
		return flowrelay.RelayTCP(ctx, guest, remote)
	}
	id := guest.ID()
	ip, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	dst, _ := h.dialer.Routes().FakeIPs.Target(netip.AddrPortFrom(ip.Unmap(), id.LocalPort))
	return h.relayTCP(ctx, guest, remote, dst)
}
func (h *gatewayHandler) relayTCP(ctx context.Context, guest, remote net.Conn, dst string) error {
	h.flowMu.Lock()
	recorder := h.gateway.recording()
	if recorder != nil {
		h.intercepted++
		h.drainingCA = recorder
	}
	h.flowMu.Unlock()
	if recorder == nil {
		return flowrelay.RelayTCP(ctx, guest, remote)
	}
	defer func() {
		h.flowMu.Lock()
		h.intercepted--
		if h.intercepted == 0 {
			h.drainingCA = nil
		}
		h.flowMu.Unlock()
	}()
	err := recorder.Relay(ctx, guest, remote, dst, "http://"+h.gateway.ip.String()+recorder.CRLPath())
	if err != nil && ctx.Err() == nil {
		h.activity.add("录制", dst+" · "+err.Error())
	}
	return err
}

func (h *gatewayHandler) serveUDP(ctx context.Context, c adapter.UDPConn, out flowrelay.Outbound) error {
	id := c.ID()
	ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return nil
	}
	if h.isGateway(ip.Unmap()) {
		if h.dialer.Routes().AppPort == 0 {
			return nil
		}
		if id.LocalPort != 53 {
			src, ok := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
			if ok {
				h.apps.ServeUDP(c, netip.AddrPortFrom(src.Unmap(), id.RemotePort), id.LocalPort)
			}
			return nil
		}
	}
	if id.LocalPort != 53 || h.dialer.Routes().FakeIPs.Contains(ip) {
		return flowrelay.ForwardUDP(ctx, c, out)
	}
	h.serveDNS(ctx, c, netip.AddrPortFrom(ip.Unmap(), id.LocalPort))
	return nil
}

func (h *gatewayHandler) serveDNS(flowCtx context.Context, c adapter.UDPConn, target netip.AddrPort) {
	var tap *capture.Tap
	var recording *capture.Recorder
	defer func() { tap.Close("") }()
	_ = dnsrelay.ServeGuest(flowCtx, c, func(ctx context.Context, msg []byte) ([]byte, error) {
		query := dnsQuestion(msg) + " → " + target.String()
		h.activity.add("DNS", query)
		if current := h.gateway.recording(); current != recording {
			tap.Close("")
			recording = current
			tap = current.Open(target.String(), "", "", false, true)
		}
		tap.Data(0, msg)
		reply, err := h.dns.Exchange(ctx, target, msg)
		if errors.Is(err, dnsrelay.ErrSilent) {
			return nil, err
		}
		if err != nil {
			h.activity.add(failureKind(err), "DNS "+query+" · "+err.Error())
			tap.Note("DNS 转发失败：" + err.Error())
		} else {
			tap.Data(1, reply)
		}
		return reply, err
	})
}

type gateway struct {
	traffic            *traffic.Meter
	system             *rpc.Client
	capture            *atomic.Pointer[capture.Recorder]
	activity           *activityBatch
	addresses          gatewayAddresses
	guest, mac         net.HardwareAddr
	ip                 netip.Addr
	hub                *networkHub
	link               *channel.Endpoint
	upBytes, downBytes atomic.Uint64
	answeredARP        atomic.Bool
	peerIPv4           atomic.Uint32
	ipv6               *guestipv6.Router
}

func (g *gateway) recording() *capture.Recorder {
	if g == nil || g.capture == nil {
		return nil
	}
	return g.capture.Load()
}

func (g *gateway) ethernet(data []byte, protocol uint16) error {
	frame := make([]byte, max(60, 14+len(data)))
	copy(frame, g.guest)
	copy(frame[6:], g.mac)
	binary.BigEndian.PutUint16(frame[12:], protocol)
	copy(frame[14:], data)
	if err := g.hub.write(frame); err != nil {
		return err
	}
	g.traffic.Observe(protocol, data, false)
	return nil
}

// networkHub has already matched the Ethernet source to this VM's MAC.
func (g *gateway) observePeer(raw []byte) {
	if portmap.Peer(g.addresses.subnet, g.ip, netip.AddrFrom4([4]byte(raw))) {
		g.peerIPv4.Store(binary.BigEndian.Uint32(raw))
	}
}
func (g *gateway) accept(frame []byte) error {
	g.traffic.Observe(binary.BigEndian.Uint16(frame[12:14]), frame[14:], true)
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case 0x0806:
		if len(frame) < 42 || !bytes.Equal(frame[14:22], []byte{0, 1, 8, 0, 6, 4, 0, 1}) || !bytes.Equal(frame[38:42], g.ip.AsSlice()) {
			return nil
		}
		reply := append([]byte(nil), frame[14:42]...)
		reply[7] = 2
		copy(reply[18:24], g.guest)
		copy(reply[24:], frame[28:32])
		copy(reply[8:14], g.mac)
		copy(reply[14:18], g.ip.AsSlice())
		if e := g.ethernet(reply, 0x0806); e != nil {
			return e
		}
		if bytes.Equal(frame[22:28], g.guest) {
			g.observePeer(frame[28:32])
		}
		g.answeredARP.Store(true)
	case 0x0800:
		if g.link == nil || !bytes.Equal(frame[:6], g.mac) || len(frame) < 34 {
			return nil
		}
		// SOCKS5 carries TCP and UDP. Do not synthesize Internet ping replies.
		if frame[14]>>4 != 4 || (frame[23] != 6 && frame[23] != 17) {
			return nil
		}
		size := int(binary.BigEndian.Uint16(frame[16:18]))
		if size < 20 || size > len(frame)-14 {
			return nil
		}
		g.observePeer(frame[26:30])
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame[14 : 14+size])})
		g.link.InjectInbound(header.IPv4ProtocolNumber, pkt)
		pkt.DecRef()
		g.upBytes.Add(uint64(size))
	case guestipv6.EtherType:
		if g.ipv6 == nil {
			return nil
		}
		packet, err := g.ipv6.Receive(frame[14:], bytes.Equal(frame[:6], g.mac))
		if err != nil || packet == nil || g.link == nil {
			return err
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
		g.link.InjectInbound(header.IPv6ProtocolNumber, pkt)
		pkt.DecRef()
		g.upBytes.Add(uint64(len(packet)))
	}
	return nil
}
func (g *gateway) transmit(ctx context.Context) error {
	return g.transmitLink(ctx, g.link)
}
func (g *gateway) transmitLink(ctx context.Context, link *channel.Endpoint) error {
	for {
		pkt := link.ReadContext(ctx)
		if pkt == nil {
			return nil
		}
		if err := g.sendPacket(pkt); err != nil {
			return err
		}
	}
}
func (g *gateway) sendPacket(pkt *stack.PacketBuffer) error {
	defer pkt.DecRef()
	b := pkt.ToBuffer()
	defer b.Release()
	data := b.Flatten()
	kind := uint16(0x0800)
	if header.IPVersion(data) == 6 {
		kind = guestipv6.EtherType
	}
	if err := g.ethernet(data, kind); err != nil {
		return err
	}
	g.downBytes.Add(uint64(len(data)))
	return nil
}

// Probe the proposed gateway before advertising it in DHCP. A live peer
// owning this address could otherwise still answer ARP after GuestGate exits.
func (g *gateway) probeAddress(ctx context.Context, port vmnet.Port) error {
	probe := make([]byte, 60)
	copy(probe, []byte{255, 255, 255, 255, 255, 255})
	copy(probe[6:12], g.mac)
	copy(probe[12:22], []byte{8, 6, 0, 1, 8, 0, 6, 4, 0, 1})
	copy(probe[22:28], g.mac)
	copy(probe[38:42], g.ip.AsSlice())
	for attempt := 0; attempt < 3; attempt++ {
		if err := port.WriteFrame(probe); err != nil {
			return err
		}
		until := time.Now().Add(350 * time.Millisecond)
		for time.Now().Before(until) {
			if err := ctx.Err(); err != nil {
				return err
			}
			frame, err := port.ReadFrame()
			if err != nil {
				return err
			}
			if claimsAddress(frame, g.ip) {
				return fmt.Errorf("%w: %s", errGatewayInUse, g.ip)
			}
		}
	}
	return nil
}

var errGatewayInUse = errors.New("虚拟网关地址已被占用")

// Check the Ethernet/IPv4 ARP sender IP, not the target IP of our own probe.
func claimsAddress(frame []byte, ip netip.Addr) bool {
	return len(frame) >= 42 && bytes.Equal(frame[12:20], []byte{8, 6, 0, 1, 8, 0, 6, 4}) && bytes.Equal(frame[28:32], ip.AsSlice())
}

type frameBackend struct {
	name string
	open func() (vmnet.Port, error)
}

func selectPort(ctx context.Context, backends []frameBackend, probe func(context.Context, vmnet.Port) error) (vmnet.Port, string, error) {
	var failures error
	for _, b := range backends {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		p, err := b.open()
		if err == nil {
			err = probe(ctx, p)
			if err == nil {
				return p, b.name, nil
			}
			p.Close()
			if errors.Is(err, errGatewayInUse) || ctx.Err() != nil {
				return nil, "", err
			}
		}
		failures = errors.Join(failures, fmt.Errorf("%s: %w", b.name, err))
	}
	// The worker protocol uses one line per UI status.
	return nil, "", fmt.Errorf("无法打开虚拟网卡：%s", strings.ReplaceAll(failures.Error(), "\n", " / "))
}

func (g *gateway) status(lease netip.Addr, linkErr error) string {
	if g.upBytes.Load() > 0 {
		return "已收到虚拟机代理流量"
	}
	parts := []string{"网关 " + g.ip.String()}
	if lease.IsValid() {
		parts = append(parts, "DHCP 已分配 "+lease.String())
	}
	if g.answeredARP.Load() {
		parts = append(parts, "已应答 guest 的网关 ARP")
	}
	if linkErr != nil && !lease.IsValid() && !g.answeredARP.Load() {
		parts = append(parts, "VMware 网卡重连失败："+strings.Join(strings.Fields(linkErr.Error()), " "))
	}
	return strings.Join(append(parts, "等待虚拟机续租或发起网络连接"), " · ")
}

func (h *gatewayHandler) DialUDP(ctx context.Context, _, peer netip.AddrPort) (net.PacketConn, error) {
	dst, err := h.dialer.Routes().FakeIPs.Target(peer)
	if err != nil {
		return nil, err
	}
	h.activity.add("UDP", dst+" · 请求转发")
	conn, err := h.dialer.DialGuestPacket(upstream.WithPurpose(ctx, upstream.UDPControl, dst), peer)
	if err != nil {
		h.activity.add(failureKind(err), "UDP "+dst+" · "+err.Error())
		h.gateway.recording().Failed(dst, true, err)
		return nil, err
	}
	return h.gateway.recording().Open(dst, "", "", false, true).Packet(conn), nil
}

func (g *gateway) startStack(ctx context.Context, client *upstream.Client) (*gatewayHandler, func(), error) {
	return g.stackOn(ctx, client, g.link)
}
func (g *gateway) stackOn(ctx context.Context, client *upstream.Client, link *channel.Endpoint) (*gatewayHandler, func(), error) {
	child, cancel := context.WithCancel(ctx)
	h := &gatewayHandler{
		gateway: g, crlSlots: make(chan struct{}, 32), activity: g.activity,
		dialer: client, ctx: child, dns: dnsrelay.New(child, client),
	}
	h.apps.Client = client
	h.apps.Relay = h.relayTCP
	h.apps.CertificateLog = func(message string) { h.activity.add("PKI", message) }
	h.dns.Gateway = func() netip.Addr { return g.ip }
	h.files.ReservedPort = client.Routes().AppPort
	session, err := dnsrelay.StartGuestSession(child, flowrelay.Config{
		Link: link, Outbound: h, RejectIPv6: g.ipv6 == nil,
		ServeTCP: h.serveTCP, ServeUDP: h.serveUDP,
	})
	if err != nil {
		cancel()
		<-h.dns.Done()
		return nil, nil, err
	}
	h.session = session
	return h, func() {
		cancel()
		h.files.Close()
		session.Close()
		<-h.dns.Done()
		h.stopFlows()
	}, nil
}

func (m *manager) gatewayRun(ctx context.Context, v VM, dev string, client *upstream.Client, mappings *portmap.Mappings, active *atomic.Pointer[capture.Recorder], p *setupProgress, session sessionControl, enableIPv6 bool) (result error) {
	// Detach and shut down this guest's stack before waiting for vmrun or
	// restarting DHCP. Existing VMnet peers retain their own data paths.
	var reconnected chan error
	var dhcpInstalled bool
	defer func() {
		if reconnected != nil {
			p.cleaning("等待 VMware 完成虚拟网卡重连")
			if err := <-reconnected; err != nil {
				p.cleanupErr = fmt.Errorf("虚拟网卡重连失败: %w", err)
			}
		}
		if dhcpInstalled {
			p.cleaning("正在撤销该网卡的 DHCP 配置并重新加载 DHCP 服务")
			if err := m.changeDHCP(v, false); err != nil {
				p.cleanupErr = errors.Join(p.cleanupErr, fmt.Errorf("撤销 DHCP: %w", err))
			}
		}
		result = errors.Join(result, p.cleanupErr)
	}()
	p.step(openGateway, "active", "正在打开 "+v.Network+" 并选择网关地址")
	guest, e := net.ParseMAC(v.MAC)
	if e != nil {
		return e
	}
	client.Traffic = new(traffic.Meter)
	g := gateway{traffic: client.Traffic, system: m.system, capture: active, activity: p.activity, guest: guest, addresses: v.scope}
	if enableIPv6 {
		g.ipv6 = guestipv6.New(v.Path+"\x00"+guest.String(), func() net.HardwareAddr { return g.mac },
			func(packet []byte) error { return g.ethernet(packet, guestipv6.EtherType) })
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	route, e := g.newForwarding(child, client)
	if e != nil {
		return e
	}
	g.link = route.link
	defer func() { p.cleaning("正在关闭代理连接和协议栈"); route.close() }()
	drivers := []frameBackend{{"VMware 驱动", func() (vmnet.Port, error) { return m.openPort(v, false) }}}
	if !v.isolated {
		drivers = append(drivers, frameBackend{"Npcap 回退", func() (vmnet.Port, error) {
			if m.system == nil {
				return vmnet.OpenNpcap(dev)
			}
			return m.openPort(v, true)
		}})
	}
	hub, e := m.networks.attach(child, v.Network, &g, drivers)
	if e != nil {
		return e
	}
	defer func() { p.cleaning("正在停止转发并释放虚拟网络端口"); m.networks.detach(v.Network, &g) }()
	if g.ipv6 != nil {
		defer func() { _ = g.ipv6.SetActive(false) }()
	}
	p.activity.add("GuestGate", "本地转发网关使用的驱动："+hub.backend)
	p.step(openGateway, "done", "本地网关已就绪，虚拟机将使用 "+g.ip.String()+" 作为默认网关")
	p.step(setDHCP, "active", "正在更新该网卡的 DHCP 配置")
	since := time.Now()
	v.gatewayIP = g.ip
	if e = m.changeDHCP(v, true); e != nil {
		return e
	}
	dhcpInstalled = true
	p.step(setDHCP, "done", "网关 "+g.ip.String()+" · DNS "+v.dns.String())
	p.step(confirmGuest, "active", "正在重连虚拟网卡，等待本次租约或首个 TCP/UDP 包")
	route.transmit(&g)
	waitingSince := time.Now()
	var lease netip.Addr
	peerAddress := func() netip.Addr {
		n := g.peerIPv4.Load()
		if n == 0 {
			return netip.Addr{}
		}
		var ip [4]byte
		binary.BigEndian.PutUint32(ip[:], n)
		return netip.AddrFrom4(ip)
	}
	bindMappings := func() error {
		return mappings.Bind(child, route.handler.session, g.ip, peerAddress())
	}
	p.state.Stats.AppEndpoint = client.Routes().AppEndpoint()
	p.state.Stats.Server, p.state.Stats.DNS = client.Display(), v.dns.String()
	sample := telemetry.Sample{At: since}
	var probeResult chan dnsrelay.Health
	var ipv6Probe <-chan bool
	startProbe := func() {
		probeResult = make(chan dnsrelay.Health, 1)
		p.state.Stats.Probing = true
		go func(f *forwarding, out chan<- dnsrelay.Health) { out <- f.handler.dns.Check(f.ctx, v.dns) }(route, probeResult)
	}
	startIPv6Probe := func() {
		if g.ipv6 != nil && ipv6Probe == nil {
			p.state.Stats.IPv6 = "probing"
			ipv6Probe = dnsrelay.ProbeIPv6(route.ctx, route.client)
		}
	}
	startIPv6Probe()
	defer func() {
		if probeResult != nil {
			cancel()
			<-probeResult
		}
	}()

	// Keep reporting while vmrun reconnects the NIC. Finish reconnecting even
	// if Stop is pressed between disconnectNamedDevice and connectNamedDevice.
	reconnected = make(chan error, 1)
	go func() {
		defer close(reconnected)
		reconnected <- renewLink(v)
	}()
	var linkErr error
	var nextLeaseRead time.Time
	var linkResult <-chan error = reconnected
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.activity.flush:
			p.report(p.state)
		case cmd := <-session.commands:
			var res ControlResult
			if child.Err() != nil || p.state.Phase != "ready" {
				res.Error = "会话尚未就绪或已停止"
			} else {
				switch cmd.Action {
				case "file-manager":
					if !v.isolated {
						res.Error = "文件管理需要专用隔离网络"
						break
					}
					route.handler.files.Dispatch(route.ctx, g.ip, cmd.File, func(r filebridge.Result, err error) {
						if err != nil {
							cmd.reply(ControlResult{Error: err.Error()})
							return
						}
						cmd.reply(ControlResult{File: &r})
					})
					continue
				case "routing-rules":
					if err := route.client.UpdateRoutingRules(cmd.RouteRules); err != nil {
						res.Error = err.Error()
					}
				case "port-mappings":
					if err := mappings.Update(child, cmd.PortMappings, route.handler.session, g.ip, peerAddress()); err != nil {
						res.Error = err.Error()
					}
				case "traffic":
					go func(command liveCommand) {
						page := g.traffic.Page(command.TrafficQuery)
						command.reply(ControlResult{Traffic: &page})
					}(cmd)
					continue
				case "connections":
					page := route.sockets.Page(cmd.Offset, cmd.Query, cmd.Kind)
					res.Page = &page
				case "disconnect-one":
					if err := route.sockets.Disconnect(cmd.ConnectionID); err != nil {
						res.Error = err.Error()
					}
				case "record":
					err := g.setRecording(v.Path, cmd.RecordingRoot, cmd.RecordTraffic, p)
					if err != nil {
						res.Error = err.Error()
						p.activity.add("错误", res.Error)
					}
				case "disconnect", "switch":
					var c *upstream.Client
					var err error
					if cmd.Action == "switch" {
						c, err = upstream.Parse(cmd.Proxy)
					} else {
						c, err = route.client.FreshTransport()
					}
					if err != nil {
						res.Error = err.Error()
						break
					}
					c.InheritRoutes(route.client)
					next, err := g.newForwarding(child, c)
					if err != nil {
						res.Error = err.Error()
						break
					}
					if g.ipv6 != nil && cmd.Action == "switch" {
						if err := g.ipv6.SetActive(false); err != nil {
							next.close()
							cmd.reply(ControlResult{Error: err.Error()})
							return err
						}
					}
					if err := g.switchForwarding(route, next); err != nil {
						next.close()
						cmd.reply(ControlResult{Error: err.Error()})
						return err
					}
					route = next
					ipv6Probe = nil
					if err := bindMappings(); err != nil {
						cmd.reply(ControlResult{Error: err.Error()})
						return err
					}
					if probeResult != nil {
						<-probeResult
						probeResult = nil
					}
					p.state.Stats.Server = c.Display()
					p.state.Stats.LocalTCPError = ""
					p.state.Stats.Health = dnsrelay.Health{}
					p.activity.add("上游", "已断开本虚拟机的原有连接，新连接使用 "+c.Display())
					startProbe()
					startIPv6Probe()
				}
			}
			if cmd.Action != "connections" {
				p.state.Stats.TCPConnections, p.state.Stats.UDPControls = route.sockets.Counts()
				p.report(p.state)
			}
			cmd.reply(res)
		case <-session.probe:
			if probeResult != nil || ipv6Probe != nil || p.state.Phase != "ready" || child.Err() != nil {
				continue
			}
			startProbe()
			startIPv6Probe()
			p.report(p.state)
		case ok := <-ipv6Probe:
			ipv6Probe = nil
			if err := g.ipv6.SetActive(ok); err != nil {
				return err
			}
			p.state.Stats.IPv6 = "error"
			if ok {
				p.state.Stats.IPv6 = "ok"
			}
			p.report(p.state)
		case health := <-probeResult:
			probeResult = nil
			p.state.Stats.Probing = false
			p.state.Stats.Health = health
			for _, check := range []struct {
				name   string
				result dnsrelay.CheckResult
			}{
				{"上游代理服务", health.Service},
				{"TCP 转发探测", health.TCP},
				{"UDP 转发探测", health.UDP},
			} {
				if check.result.State == "error" || check.result.State == "unsupported" {
					p.activity.add("上游", check.name+" · "+check.result.Detail)
				}
			}
			p.report(p.state)
		case err := <-route.sent:
			return err
		case <-hub.done:
			cancel()
			<-route.sent
			return hub.err
		case linkErr = <-linkResult:
			if linkErr != nil {
				p.activity.add("错误", "虚拟网卡重连 · "+linkErr.Error())
			}
			linkResult = nil
			reconnected = nil // The reconnect command has returned; no wait during shutdown.
		case now := <-ticker.C:
			if g.ipv6 != nil {
				if err := g.ipv6.Refresh(now); err != nil {
					return err
				}
			}
			before := p.state
			p.state.Stats.TCPConnections, p.state.Stats.UDPControls = route.sockets.Counts()
			if recorder := active.Load(); recorder != nil && p.state.RecordingError == "" {
				if e := recorder.Status(); e != nil {
					active.Swap(nil).Close()
					p.state.Recording = false
					p.state.RecordingError = e.Error()
					p.activity.add("错误", e.Error())
				}
			}
			up := g.upBytes.Load()
			needsPeer := mappings.Enabled() && g.peerIPv4.Load() == 0
			if p.state.Phase == "starting" && (up == 0 || needsPeer) && !now.Before(nextLeaseRead) {
				if observed := currentLease(v, since, now); observed.IsValid() {
					lease = observed
					g.observePeer(observed.AsSlice())
				}
				nextLeaseRead = now.Add(3 * time.Second)
			}
			if mappings.Enabled() {
				if err := bindMappings(); err != nil {
					return err
				}
			}
			p.state.Stats.Sample(&sample, now, up, g.downBytes.Load())
			p.state.Stats.LocalTCPError = ""
			if detail := route.handler.localTCPError.Load(); detail != nil {
				p.state.Stats.LocalTCPError = *detail
			}
			mapped := mappings.Ready()
			if p.state.Phase == "starting" && child.Err() == nil && mapped && (lease.IsValid() || up > 0) {
				evidence := "已收到虚拟机 TCP/UDP 流量"
				if lease.IsValid() {
					evidence = "已确认本次 DHCP 租约 " + lease.String()
				}
				startProbe()
				p.step(confirmGuest, "done", evidence)
			}
			status := g.status(lease, linkErr)
			p.state.ShowGuestHelp = leaseHintDue(now.Sub(waitingSince), lease, up)
			if p.state.Phase != "ready" {
				if !mapped && up > 0 {
					status = "正在等待虚拟机的网段内 IPv4 地址以启用端口映射"
				}
				p.state.Steps[confirmGuest].Detail = status
			}
			if p.state != before || p.activity.pending() {
				p.report(p.state)
			}
		}
	}
}

func leaseHintDue(elapsed time.Duration, lease netip.Addr, receivedBytes uint64) bool {
	return elapsed >= 10*time.Second && !lease.IsValid() && receivedBytes == 0
}
