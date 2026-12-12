package routing

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// The zero value keeps existing VM profiles in whole-machine mode.
type AppProxy struct {
	Enabled         bool
	Address         string
	AutoCertificate bool
}

func (a AppProxy) Endpoint() (string, uint16, error) {
	if !a.Enabled {
		return "", 0, nil
	}
	raw := strings.TrimSpace(a.Address)
	if raw == "" {
		raw = "guestgate.test:3080"
	}
	host, port, err := net.SplitHostPort(raw)
	n, e := strconv.ParseUint(port, 10, 16)
	host = strings.TrimSuffix(host, ".")
	if err != nil || e != nil || n == 0 || n == 53 || n == 80 || strings.HasSuffix(host, ".") || !ValidHost(host) || strings.Contains(raw, "[") {
		return "", 0, errors.New("请填写代理域名和端口，例如 guestgate.test:3080。端口范围 1–65535，保留 53 和 80。")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", 0, errors.New("代理名称请填写域名")
	}
	return host, uint16(n), nil
}

func ValidHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	if strings.ContainsAny(host, "*:/[]") || strings.HasSuffix(host, "..") {
		return false
	}
	_, ok := ruleHost(host)
	return ok
}
