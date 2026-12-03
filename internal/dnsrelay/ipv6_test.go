package dnsrelay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

type ipv6ProbeDialer func(context.Context, string, string) (net.Conn, error)

func (dial ipv6ProbeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return dial(ctx, network, address)
}

func TestIPv6ProbeRequiresAnUpstreamReply(t *testing.T) {
	for _, valid := range []bool{true, false} {
		name := "invalid DNS reply"
		if valid {
			name = "valid DNS reply"
		}
		t.Run(name, func(t *testing.T) {
			received, release := make(chan struct{}), make(chan struct{})
			result := ProbeIPv6(t.Context(), ipv6ProbeDialer(func(ctx context.Context, network, address string) (net.Conn, error) {
				endpoint, err := netip.ParseAddrPort(address)
				if err != nil || !endpoint.Addr().Is6() || network != "tcp" {
					t.Errorf("probe did not dial a literal IPv6 target over TCP: %s %s", network, address)
					return nil, errors.New("invalid test target")
				}
				if address != "[2620:fe::fe]:53" {
					return nil, errors.New("test target unavailable")
				}
				guest, proxy := net.Pipe()
				go func() {
					defer proxy.Close()
					query, err := readDNSFrame(proxy)
					if err != nil {
						return
					}
					close(received)
					select {
					case <-ctx.Done():
						return
					case <-release:
					}
					if valid {
						query[4] |= 0x80
					}
					proxy.Write(query)
				}()
				return guest, nil
			}))
			select {
			case <-received:
			case <-time.After(3 * time.Second):
				t.Fatal("proxy did not receive the DNS query")
			}
			select {
			case <-result:
				t.Fatal("probe finished before the upstream replied")
			default:
			}
			close(release)
			select {
			case got := <-result:
				if got != valid {
					t.Fatalf("probe returned %v, want %v", got, valid)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("probe did not finish")
			}
		})
	}
}
