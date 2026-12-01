package dnsrelay

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/threatexpert/flowrelay"
	"github.com/threatexpert/flowrelay/core/adapter"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type guestPolicyLink struct {
	guestPacketPipe
	id stack.TransportEndpointID
}

func (c guestPolicyLink) ID() stack.TransportEndpointID { return c.id }

type policyUpstream struct {
	flowrelay.Outbound
	net.PacketConn
}

func (p policyUpstream) DialUDP(context.Context, netip.AddrPort, netip.AddrPort) (net.PacketConn, error) {
	return p.PacketConn, nil
}

func TestGuestSessionOrdinaryUDPPortPolicy(t *testing.T) {
	if _, ok := any(&flowrelay.Config{}).(interface {
		SetUDPIdleTimeout(uint16, time.Duration) error
	}); !ok {
		t.Skip("dependency predates per-port UDP idle timeouts")
	}
	// Capture the context used by ordinary forwarding. Its port policy also
	// applies when the packet handler delegates to flowrelay.ForwardUDP.
	captured := make(chan context.Context, 1)
	s, err := StartGuestSession(t.Context(), flowrelay.Config{
		Link: channel.New(16, 1500, ""), Outbound: policyUpstream{},
		ServeUDP: func(ctx context.Context, _ adapter.UDPConn, _ flowrelay.Outbound) error {
			captured <- context.WithoutCancel(ctx)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	probe, probePeer := net.Pipe()
	s.HandleUDP(guestPolicyLink{guestPacketPipe: guestPacketPipe{probe}})
	ctx := <-captured
	s.Close()
	probePeer.Close()

	for _, tc := range []struct {
		port uint16
		want time.Duration
	}{{53, 15 * time.Second}, {443, time.Minute}} {
		synctest.Test(t, func(t *testing.T) {
			guest, peer := net.Pipe()
			defer peer.Close()
			up, upstreamPeer := net.Pipe()
			defer upstreamPeer.Close()
			link := guestPolicyLink{guestPacketPipe{guest}, stack.TransportEndpointID{
				LocalAddress: tcpip.AddrFrom4([4]byte{192, 0, 2, 53}), LocalPort: tc.port,
				RemoteAddress: tcpip.AddrFrom4([4]byte{192, 0, 2, 8}), RemotePort: 54000,
			}}
			// Bound the test even if forwarding forgets to expire.
			limit := time.AfterFunc(2*time.Minute, func() { upstreamPeer.Close() })
			defer limit.Stop()
			start := time.Now()
			err := flowrelay.ForwardUDP(ctx, link, policyUpstream{PacketConn: guestPacketPipe{up}})
			if elapsed := time.Since(start); err != nil || elapsed != tc.want {
				t.Fatalf("port %d ended after %v (%v), want normal expiry after %v", tc.port, elapsed, err, tc.want)
			}
		})
	}
}
