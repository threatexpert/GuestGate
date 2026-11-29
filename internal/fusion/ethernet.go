package fusion

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
)

// Each private cable has exactly one client. Its reservation remains valid for
// renewals and rebinds, without changing the Mac's own routes or DHCP services.
type segment struct {
	clientMAC, gatewayMAC net.HardwareAddr
	client, gateway, dns  netip.Addr
	prefix                netip.Prefix
}

func (s segment) ethernet(to []byte, kind uint16, payload []byte) []byte {
	frame := make([]byte, max(60, 14+len(payload)))
	copy(frame[:6], to)
	copy(frame[6:12], s.gatewayMAC)
	binary.BigEndian.PutUint16(frame[12:], kind)
	copy(frame[14:], payload)
	return frame
}

func (s segment) arp(payload []byte) []byte {
	if len(payload) < 28 || !bytes.Equal(payload[:8], []byte{0, 1, 8, 0, 6, 4, 0, 1}) ||
		!bytes.Equal(payload[8:14], s.clientMAC) || !bytes.Equal(payload[24:28], s.gateway.AsSlice()) {
		return nil
	}
	reply := append([]byte(nil), payload[:28]...)
	reply[7] = 2
	copy(reply[18:28], payload[8:18])
	copy(reply[8:14], s.gatewayMAC)
	copy(reply[14:18], s.gateway.AsSlice())
	return s.ethernet(s.clientMAC, 0x0806, reply)
}

func dhcpOptions(b []byte) (map[byte][]byte, bool) {
	out := make(map[byte][]byte)
	for len(b) > 0 {
		k := b[0]
		b = b[1:]
		switch k {
		case 0:
			continue
		case 255:
			return out, true
		}
		if len(b) < 1 || int(b[0]) > len(b)-1 {
			return nil, false
		}
		n := int(b[0])
		out[k] = b[1 : 1+n]
		b = b[1+n:]
	}
	return nil, false
}

func (s segment) dhcp(b []byte) (reply []byte, leased bool) {
	if len(b) < 240 || !bytes.Equal(b[:3], []byte{1, 1, 6}) ||
		!bytes.Equal(b[24:28], []byte{0, 0, 0, 0}) || !bytes.Equal(b[28:34], s.clientMAC) ||
		!bytes.Equal(b[236:240], []byte{99, 130, 83, 99}) {
		return nil, false
	}
	opts, ok := dhcpOptions(b[240:])
	if !ok || len(opts[53]) != 1 {
		return nil, false
	}
	if id, ok := opts[54]; ok && !bytes.Equal(id, s.gateway.AsSlice()) {
		return nil, false
	}
	kind := byte(2)
	switch opts[53][0] {
	case 1: // DISCOVER
	case 3:
		want := opts[50]
		if want == nil {
			want = b[12:16]
		}
		kind = 5
		if !bytes.Equal(want, s.client.AsSlice()) {
			kind = 6
		}
	default:
		return nil, false
	}
	result := make([]byte, 240, 320)
	copy(result[:3], []byte{2, 1, 6})
	copy(result[4:8], b[4:8])
	copy(result[10:12], b[10:12])
	copy(result[28:44], b[28:44])
	copy(result[236:240], b[236:240])
	add := func(k byte, data []byte) {
		result = append(result, k, byte(len(data)))
		result = append(result, data...)
	}
	add(53, []byte{kind})
	add(54, s.gateway.AsSlice())
	if kind != 6 {
		copy(result[16:20], s.client.AsSlice())
		add(51, []byte{0, 0, 14, 16}) // 3600 seconds
		add(1, net.CIDRMask(s.prefix.Bits(), 32))
		add(3, s.gateway.AsSlice())
		add(6, s.dns.AsSlice())
	}
	result = append(result, 255)
	for len(result) < 300 {
		result = append(result, 0)
	}
	dest := netip.AddrFrom4([4]byte{255, 255, 255, 255})
	mac := []byte{255, 255, 255, 255, 255, 255}
	if kind == 5 && bytes.Equal(b[12:16], s.client.AsSlice()) && b[10]&0x80 == 0 {
		dest = s.client
		mac = s.clientMAC
	}
	p := make([]byte, 28+len(result))
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	copy(p[12:16], s.gateway.AsSlice())
	copy(p[16:20], dest.AsSlice())
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(p[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(p[20:], 67)
	binary.BigEndian.PutUint16(p[22:], 68)
	binary.BigEndian.PutUint16(p[24:], uint16(len(result)+8))
	copy(p[28:], result)
	return s.ethernet(mac, 0x0800, p), kind == 5
}
