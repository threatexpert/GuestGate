package fusion

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
)

func TestLeaseAndRenewal(t *testing.T) {
	guest := net.HardwareAddr{0, 12, 41, 1, 2, 3}
	s := segment{guest, net.HardwareAddr{2, 1, 1, 1, 1, 1}, netip.MustParseAddr("172.19.0.100"), netip.MustParseAddr("172.19.0.2"), netip.MustParseAddr("8.8.8.8"), netip.MustParsePrefix("172.19.0.0/24")}
	base := make([]byte, 240)
	copy(base, []byte{1, 1, 6})
	copy(base[4:], []byte{1, 2, 3, 4})
	copy(base[28:], guest)
	copy(base[236:], []byte{99, 130, 83, 99})
	for _, tc := range []struct {
		name    string
		options []byte
		renew   bool
		want    byte
	}{
		{"discover", []byte{53, 1, 1, 255}, false, 2},
		{"select", []byte{53, 1, 3, 50, 4, 172, 19, 0, 100, 255}, false, 5},
		{"renew", []byte{53, 1, 3, 255}, true, 5},
		{"stale NAT lease", []byte{53, 1, 3, 50, 4, 192, 168, 0, 128, 255}, false, 6},
		{"selected another server", []byte{53, 1, 3, 54, 4, 192, 168, 0, 1, 255}, true, 0},
		{"truncated option", []byte{53, 1}, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := append(append([]byte{}, base...), tc.options...)
			if tc.renew {
				copy(b[12:16], s.client.AsSlice())
			}
			frame, leased := s.dhcp(b)
			if tc.want == 0 {
				if frame != nil || leased {
					t.Fatal("unexpected response")
				}
				return
			}
			o, ok := dhcpOptions(frame[14+28+240:])
			if !ok || !bytes.Equal(o[53], []byte{tc.want}) || leased != (tc.want == 5) {
				t.Fatal(o, leased)
			}
			if tc.want != 6 && (!bytes.Equal(o[6], s.dns.AsSlice()) || !bytes.Equal(o[3], s.gateway.AsSlice()) || binary.BigEndian.Uint32(o[51]) != 3600) {
				t.Fatal("wrong lease options")
			}
			if tc.renew && tc.want == 5 && !bytes.Equal(frame[:6], guest) {
				t.Fatal("renewal must reach the client")
			}
		})
	}
	base[28] ^= 1
	if f, _ := s.dhcp(append(base, 53, 1, 1, 255)); f != nil {
		t.Fatal("served foreign MAC")
	}
}

func TestSubnetExclusions(t *testing.T) {
	existing := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/17")}
	dns := netip.MustParseAddr("192.168.255.53")
	p, err := chooseSubnet("example.vmx", dns, existing)
	if err != nil || p.Contains(dns) || p.Bits() != 24 {
		t.Fatal(p, err)
	}
	for _, e := range existing {
		if p.Overlaps(e) {
			t.Fatal(p, e)
		}
	}
	if _, err = chooseSubnet("example.vmx", dns, append(existing, netip.MustParsePrefix("192.168.0.0/16"))); err == nil {
		t.Fatal("overlapping address pools accepted")
	}
}
