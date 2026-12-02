package fusion

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// Exercise the full frame filter with a guest response addressed to the gateway.
// An unreachable upstream ensures that the successful round trip stays on the VM link.
func TestMappedUDPOnPrivateWire(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	reserved, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	listen := reserved.LocalAddr().(*net.UDPAddr)
	reserved.Close()
	cfg := Config{VM: "mapped.vmx", Proxy: "http://127.0.0.1:1", DNS: "192.0.2.53", GuestMAC: "00:0c:29:01:02:03", LinkMAC: "02:00:00:00:00:01"}
	wire, guest := net.Pipe()
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	ready := make(chan struct{})
	commands := make(chan Command)
	replies := make(chan LiveEvent, 1)
	go func() {
		done <- Run(ctx, cfg, wire, nil, func(msg string) {
			if strings.HasPrefix(msg, "READY ") {
				close(ready)
			}
		}, commands, func(e LiveEvent) {
			if e.ID != 0 {
				replies <- e
			}
		})
	}()
	t.Cleanup(func() { stop(); guest.Close() })
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("gateway did not start")
	}
	apply := func(id uint64, raw string) {
		t.Helper()
		select {
		case commands <- Command{ID: id, Action: "port-mappings", PortMappings: raw}:
		case <-time.After(3 * time.Second):
			t.Fatal("engine did not accept update")
		}
		select {
		case e := <-replies:
			if e.ID != id || e.Error != "" {
				t.Fatal(e)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("engine did not apply update")
		}
	}
	apply(1, fmt.Sprintf("UDP %d:4444", listen.Port))
	apply(2, fmt.Sprintf("UDP %d:4445", listen.Port))
	host, err := net.DialUDP("udp4", nil, listen)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	if err := host.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := guest.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := host.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var n uint16
	if err := binary.Read(guest, binary.BigEndian, &n); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, n)
	if _, err := io.ReadFull(guest, frame); err != nil {
		t.Fatal(err)
	}
	if len(frame) < 46 {
		t.Fatalf("short frame: %x", frame)
	}
	ip := header.IPv4(frame[14:])
	udp := header.UDP(ip.Payload())
	if udp.DestinationPort() != 4445 || string(udp.Payload()) != "ping" || net.HardwareAddr(frame[:6]).String() != cfg.GuestMAC {
		t.Fatalf("unexpected guest frame: %x", frame)
	}
	source, target := ip.SourceAddress(), ip.DestinationAddress()
	ip.SetSourceAddress(target)
	ip.SetDestinationAddress(source)
	ip.SetChecksum(0)
	ip.SetChecksum(^ip.CalculateChecksum())
	ephemeral := udp.SourcePort()
	udp.SetSourcePort(4445)
	udp.SetDestinationPort(ephemeral)
	udp.SetChecksum(0)
	copy(udp.Payload(), "pong")
	mac := [6]byte(frame[:6])
	copy(frame[:6], frame[6:12])
	copy(frame[6:12], mac[:])
	if err := binary.Write(guest, binary.BigEndian, n); err != nil {
		t.Fatal(err)
	}
	if _, err := guest.Write(frame); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 32)
	size, err := host.Read(reply)
	if err != nil || string(reply[:size]) != "pong" {
		t.Fatalf("mapped reply %q: %v", reply[:size], err)
	}
	apply(3, "")
	released, err := net.ListenUDP("udp4", listen)
	if err != nil {
		t.Fatal("removed rule retained its host port", err)
	}
	released.Close()
	apply(4, fmt.Sprintf("UDP %d:4445", listen.Port))
	stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("gateway did not stop")
	}
	reused, err := net.ListenUDP("udp4", listen)
	if err != nil {
		t.Fatal("host port still bound", err)
	}
	reused.Close()
}
