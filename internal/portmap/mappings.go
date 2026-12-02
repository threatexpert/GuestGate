// Package portmap manages the host listeners configured for a single VM.
package portmap

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/threatexpert/flowrelay"
)

type rule struct {
	protocol string
	listen   netip.AddrPort
	guest    uint16
}

type Mappings struct {
	rules   []rule
	session *flowrelay.Session
	guest   netip.Addr
	active  map[rule]*flowrelay.PortMapping
}

// Parse accepts one "protocol [IPv4:]host-port:guest-port" rule per line.
func Parse(raw string) (*Mappings, error) {
	if len(raw) > 4096 {
		return nil, errors.New("端口映射配置过长")
	}
	m := &Mappings{}
	for i, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		invalid := fmt.Errorf("端口映射第 %d 行格式无效，示例：TCP 13389:3389 或 UDP 0.0.0.0:13389:3389", i+1)
		if len(fields) != 2 {
			return nil, invalid
		}
		protocol := strings.ToUpper(fields[0])
		if protocol != "TCP" && protocol != "UDP" {
			return nil, invalid
		}
		parts := strings.Split(fields[1], ":")
		ip := loopback
		if len(parts) == 3 {
			var err error
			ip, err = netip.ParseAddr(parts[0])
			if err != nil || !ip.Is4() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
				return nil, invalid
			}
			parts = parts[1:]
		}
		if len(parts) != 2 {
			return nil, invalid
		}
		host, hErr := strconv.ParseUint(parts[0], 10, 16)
		guest, gErr := strconv.ParseUint(parts[1], 10, 16)
		if hErr != nil || gErr != nil || host == 0 || guest == 0 {
			return nil, invalid
		}
		r := rule{protocol: protocol, listen: netip.AddrPortFrom(ip, uint16(host)), guest: uint16(guest)}
		for _, other := range m.rules {
			if other.overlaps(r) {
				return nil, fmt.Errorf("端口映射第 %d 行的监听地址与已有规则冲突：%s %s", i+1, protocol, r.listen)
			}
		}
		m.rules = append(m.rules, r)
	}
	return m, nil
}

var loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})

func (m *Mappings) Enabled() bool { return len(m.rules) != 0 }
func (m *Mappings) Ready() bool   { return !m.Enabled() || m.session != nil }

// Peer accepts only usable addresses on the selected guest's Ethernet segment.
// Callers identify the guest by its NIC before supplying an observed address.
func Peer(prefix netip.Prefix, gateway, ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || !prefix.Contains(ip) || ip == gateway {
		return false
	}
	subnet := prefix.Masked()
	return ip != subnet.Addr() && subnet.Contains(ip.Next())
}

func (r rule) overlaps(other rule) bool {
	return r.protocol == other.protocol && r.listen.Port() == other.listen.Port() &&
		(r.listen == other.listen || r.listen.Addr().IsUnspecified() || other.listen.Addr().IsUnspecified())
}

func (m *Mappings) open(ctx context.Context, session *flowrelay.Session, gateway, guest netip.Addr, r rule) error {
	target := netip.AddrPortFrom(guest, r.guest)
	listen := session.MapTCP
	if r.protocol == "UDP" {
		listen = session.MapUDP
	}
	handle, err := listen(ctx, r.listen, gateway, target)
	if err != nil {
		return fmt.Errorf("无法启用端口映射 %s %s → %s: %w", r.protocol, r.listen, target, err)
	}
	m.active[r] = handle
	return nil
}

func (m *Mappings) remove(r rule) {
	m.active[r].Close()
	delete(m.active, r)
}

// The VM event loop owns all binding and reconciliation operations.
func (m *Mappings) Bind(ctx context.Context, session *flowrelay.Session, gateway, guest netip.Addr) error {
	if !guest.IsValid() || (session == m.session && guest == m.guest) {
		return nil
	}
	for r := range m.active {
		m.remove(r)
	}
	m.active = make(map[rule]*flowrelay.PortMapping)
	m.session, m.guest = nil, netip.Addr{}
	for _, r := range m.rules {
		if err := m.open(ctx, session, gateway, guest, r); err != nil {
			for r := range m.active {
				m.remove(r)
			}
			return err
		}
	}
	m.session, m.guest = session, guest
	return nil
}

func (m *Mappings) Update(ctx context.Context, raw string, session *flowrelay.Session, gateway, guest netip.Addr) error {
	next, err := Parse(raw)
	if err != nil {
		return err
	}
	if len(next.rules) == 0 {
		for r := range m.active {
			m.remove(r)
		}
		m.rules = nil
		return nil
	}
	if !guest.IsValid() {
		return errors.New("尚未取得虚拟机 IPv4 地址，请稍后重试")
	}
	if err := m.Bind(ctx, session, gateway, guest); err != nil {
		return err
	}

	wanted := make(map[rule]bool, len(next.rules))
	var fresh, replacements, opened, displaced []rule
	for _, r := range next.rules {
		wanted[r] = true
		if m.active[r] != nil {
			continue
		}
		conflict := false
		for old := range m.active {
			if r.overlaps(old) {
				conflict = true
				break
			}
		}
		if conflict {
			replacements = append(replacements, r)
		} else {
			fresh = append(fresh, r)
		}
	}

	// Bind unrelated ports first. A typo or an occupied port should not interrupt
	// existing connections. Only overlapping replacements require closing first.
	for _, r := range append(fresh, replacements...) {
		for old := range m.active {
			if r.overlaps(old) {
				m.remove(old)
				displaced = append(displaced, old)
			}
		}
		if err := m.open(ctx, session, gateway, guest, r); err != nil {
			for _, added := range opened {
				m.remove(added)
			}
			for _, old := range displaced {
				if restore := m.open(ctx, session, gateway, guest, old); restore != nil {
					err = errors.Join(err, fmt.Errorf("恢复原端口映射失败：%w", restore))
				}
			}
			return err
		}
		opened = append(opened, r)
	}
	for old := range m.active {
		if !wanted[old] {
			m.remove(old)
		}
	}
	m.rules = next.rules
	return nil
}
