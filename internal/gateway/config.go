package gateway

import (
	"fmt"
	"net/netip"
	"strings"

	"guestgate/internal/routing"
	"guestgate/internal/settings"
)

type Config struct {
	AppProxy                     routing.AppProxy
	RouteRules                   string
	PortMappings                 string
	VM, Proxy, RESTPassword, DNS string
	FakeIP                       bool
	EnableIPv6                   bool
	AllowHostAccess              bool
	RecordTraffic                bool
	RecordingRoot                string
}

const DefaultDNS = settings.DefaultDNS

func DNSAddress(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = DefaultDNS
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Addr{}, fmt.Errorf("请输入有效的 IPv4 DNS 地址")
	}
	return ip, nil
}
