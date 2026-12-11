package traffic

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

func validName(name string) bool {
	if name == "" || len(name) > 253 || strings.Trim(name, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789_-") != "" {
			return false
		}
	}
	return true
}
func NormalizeHidden(raw string) (string, error) {
	if len(raw) > 24*1024 {
		return "", errors.New("隐藏名单最多 24 KiB")
	}
	seen := map[string]bool{}
	var lines []string
	for i, line := range strings.Split(strings.TrimPrefix(raw, "\uFEFF"), "\n") {
		s := strings.ToLower(strings.TrimSpace(line))
		if s == "" {
			continue
		}
		if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
			s = ip.Unmap().String()
		} else {
			s = strings.TrimSuffix(s, ".")
			if !validName(strings.TrimPrefix(s, "*.")) {
				return "", fmt.Errorf("隐藏名单第 %d 行需要域名或 IP", i+1)
			}
		}
		if !seen[s] {
			seen[s] = true
			lines = append(lines, s)
		}
	}
	return strings.Join(lines, "\n"), nil
}
