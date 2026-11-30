package gateway

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/rpc"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"guestgate/internal/capture"
	"guestgate/internal/elevation"
	"guestgate/internal/vmnet"
)

func StartMachineClient(purpose string) (*rpc.Client, error) {
	stream, err := elevation.Start(purpose)
	if err != nil {
		return nil, err
	}
	return rpc.NewClient(stream), nil
}
func ServeMachine(args []string) error {
	if len(args) != 4 || (args[0] != "network" && args[0] != "public-ca") {
		return errors.New("未知授权用途")
	}
	stream, caller, err := elevation.Accept(args[1:])
	if err != nil {
		return err
	}
	defer windows.CloseHandle(caller)
	defer stream.Close()
	// All machine operations use VMware from HKLM and the built-in Windows
	// PowerShell modules, even when UAC is approved with a different account.
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	windir, err := windows.GetWindowsDirectory()
	if err != nil {
		return err
	}
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return err
	}
	if err = os.Chdir(system); err != nil {
		return err
	}
	for name, value := range map[string]string{"SystemRoot": windir, "ProgramData": programData, "PSModulePath": filepath.Join(system, "WindowsPowerShell", "v1.0", "Modules")} {
		if err = os.Setenv(name, value); err != nil {
			return err
		}
	}
	svc := &machineNetwork{caller: caller, staged: make(map[string]StageRequest), ports: make(map[uint64]vmnet.Port)}
	server := rpc.NewServer()
	if args[0] == "network" {
		if err = server.RegisterName("Network", svc); err != nil {
			stream.Close()
			return err
		}
	}
	var certMethods any = new(capture.PublicCertificateService)
	if args[0] == "network" {
		certMethods = new(capture.MachineCertificate)
	}
	if err = server.RegisterName("Certificate", certMethods); err != nil {
		stream.Close()
		return err
	}
	defer func() {
		if svc.lock != 0 {
			windows.CloseHandle(svc.lock)
		}
	}()
	server.ServeConn(stream)
	// The pipe also closes if the desktop worker crashes.
	for _, p := range svc.ports {
		p.Close()
	}
	for _, v := range svc.dhcp.guests {
		err = errors.Join(err, svc.dhcp.change(v, false))
	}
	for _, req := range svc.staged {
		err = errors.Join(err, unstageAdapter(req))
	}
	return err
}

type machineNetwork struct {
	lock    windows.Handle
	mu      sync.Mutex
	caller  windows.Handle
	dhcp    dhcpTable
	staged  map[string]StageRequest
	portsMu sync.RWMutex
	ports   map[uint64]vmnet.Port
	next    uint64
}

func acquireNetworkLock() (windows.Handle, error) {
	name, _ := windows.UTF16PtrFromString(`Global\GuestGate-VMware-DHCP`)
	h, err := windows.CreateMutex(nil, false, name)
	if err == nil {
		return h, nil
	}
	if h != 0 {
		windows.CloseHandle(h)
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return 0, errors.New("已有另一个 GuestGate 窗口正在管理网络，请在同一窗口启用多台虚拟机")
	}
	return 0, fmt.Errorf("无法取得 VMware 配置锁：%w", err)
}
func (s *machineNetwork) Acquire(_ bool, _ *bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock != 0 {
		return nil
	}
	var err error
	s.lock, err = acquireNetworkLock()
	return err
}
func (s *machineNetwork) Release(_ bool, _ *bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == 0 {
		return nil
	}
	if len(s.staged) > 0 || len(s.dhcp.guests) > 0 {
		return errors.New("后台仍有待清理的网络配置")
	}
	err := windows.CloseHandle(s.lock)
	s.lock = 0
	return err
}
func validOwner(owner string) bool {
	b, err := hex.DecodeString(owner)
	return err == nil && len(b) == 32
}
func privateNetwork(name, owner string) bool {
	n, err := strconv.Atoi(strings.TrimPrefix(name, "vmnet"))
	if err != nil || n < 2 || n > 19 || n == 8 || name != fmt.Sprintf("vmnet%d", n) || !validOwner(owner) {
		return false
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, vmnetRegistry+name, registry.QUERY_VALUE|registry.WOW64_32KEY)
	if err != nil {
		return false
	}
	defer key.Close()
	actual, _, err := key.GetStringValue("GuestGateOwner")
	return err == nil && actual == owner
}
func (s *machineNetwork) Isolate(req NetworkRequest, reply *NetworkInfo) error {
	if !validOwner(req.Owner) {
		return errors.New("无效的虚拟机标识")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == 0 {
		return errors.New("网络配置会话已结束")
	}
	return provisionNetwork(req, reply)
}
func (s *machineNetwork) Stage(req StageRequest, _ *bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == 0 {
		return errors.New("网络配置会话已结束")
	}
	if err := stageAdapter(req); err != nil {
		return err
	}
	s.staged[req.Network] = req
	return nil
}
func (s *machineNetwork) Unstage(req StageRequest, _ *bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == 0 {
		return errors.New("网络配置会话已结束")
	}
	if s.staged[req.Network] != req {
		return errors.New("专用网卡未登记")
	}
	if err := unstageAdapter(req); err != nil {
		return err
	}
	delete(s.staged, req.Network)
	return nil
}

type DHCPRequest struct {
	MAC, Network, Owner string
	Subnet              netip.Prefix
	Gateway, DNS        netip.Addr
	Enable              bool
}

func (m *manager) changeDHCP(v VM, enable bool) error {
	if m.system == nil {
		return m.dhcp.change(v, enable)
	}
	return m.system.Call("Network.DHCP", DHCPRequest{v.MAC, v.Network, ownerID(v.Path), v.subnet, v.gatewayIP, v.dns, enable}, new(bool))
}
func (s *machineNetwork) DHCP(req DHCPRequest, _ *bool) error {
	mac, err := net.ParseMAC(req.MAC)
	if err != nil || len(mac) != 6 || !req.Subnet.Addr().Is4() || req.Subnet.Bits() != 24 || req.Subnet != req.Subnet.Masked() || !req.Subnet.Contains(req.Gateway) || !req.DNS.Is4() {
		return errors.New("无效的 DHCP 配置")
	}
	if req.Network != "vmnet1" && !privateNetwork(req.Network, req.Owner) {
		return errors.New("无效的 VMware 网络")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == 0 {
		return errors.New("网络配置会话已结束")
	}
	return s.dhcp.change(VM{MAC: mac.String(), subnet: req.Subnet, gatewayIP: req.Gateway, dns: req.DNS}, req.Enable)
}

type PortRequest struct {
	Network, Owner string
	Npcap          bool
}
type PortReply struct {
	Handle windows.Handle
	ID     uint64
}

func (s *machineNetwork) Open(req PortRequest, reply *PortReply) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == 0 {
		return errors.New("网络配置会话已结束")
	}
	if req.Network != "vmnet1" && !privateNetwork(req.Network, req.Owner) {
		return errors.New("无效的 VMware 网络")
	}
	if !req.Npcap {
		p, err := vmnet.Open(req.Network)
		if err != nil {
			return err
		}
		defer p.Close()
		reply.Handle, err = p.(interface {
			DuplicateTo(windows.Handle) (windows.Handle, error)
		}).DuplicateTo(s.caller)
		return err
	}
	if req.Network != "vmnet1" {
		return errors.New("Npcap 仅适用于共享网络")
	}
	dev, err := captureDevice(VM{Network: req.Network})
	if err != nil {
		return err
	}
	p, err := vmnet.OpenNpcap(dev)
	if err != nil {
		return err
	}
	s.portsMu.Lock()
	defer s.portsMu.Unlock()
	s.next++
	s.ports[s.next] = p
	reply.ID = s.next
	return nil
}

type FrameRequest struct {
	ID    uint64
	Frame []byte
}

func (s *machineNetwork) port(id uint64) (vmnet.Port, error) {
	p := s.ports[id]
	if p == nil {
		return nil, errors.New("网卡已关闭")
	}
	return p, nil
}
func (s *machineNetwork) Read(id uint64, frame *[]byte) error {
	s.portsMu.RLock()
	defer s.portsMu.RUnlock()
	p, err := s.port(id)
	if err != nil {
		return err
	}
	*frame, err = p.ReadFrame()
	return err
}
func (s *machineNetwork) Write(req FrameRequest, _ *bool) error {
	if len(req.Frame) < 14 || len(req.Frame) > 65535 {
		return errors.New("无效的以太网帧")
	}
	s.portsMu.RLock()
	defer s.portsMu.RUnlock()
	p, err := s.port(req.ID)
	if err != nil {
		return err
	}
	return p.WriteFrame(req.Frame)
}
func (s *machineNetwork) ClosePort(id uint64, _ *bool) error {
	s.portsMu.Lock()
	defer s.portsMu.Unlock()
	if p := s.ports[id]; p != nil {
		delete(s.ports, id)
		p.Close()
	}
	return nil
}

type remotePcap struct {
	client *rpc.Client
	id     uint64
}

func (p remotePcap) ReadFrame() ([]byte, error) {
	var b []byte
	err := p.client.Call("Network.Read", p.id, &b)
	return b, err
}
func (p remotePcap) WriteFrame(b []byte) error {
	return p.client.Call("Network.Write", FrameRequest{p.id, b}, new(bool))
}
func (p remotePcap) Close() { p.client.Call("Network.ClosePort", p.id, new(bool)) }
func (m *manager) openPort(v VM, npcap bool) (vmnet.Port, error) {
	if m.system == nil {
		return vmnet.Open(v.Network)
	}
	var reply PortReply
	if err := m.system.Call("Network.Open", PortRequest{v.Network, ownerID(v.Path), npcap}, &reply); err != nil {
		return nil, err
	}
	if npcap {
		return remotePcap{m.system, reply.ID}, nil
	}
	return vmnet.FromHandle(reply.Handle), nil
}
