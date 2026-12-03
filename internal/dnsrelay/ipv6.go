package dnsrelay

import (
	"context"
	"crypto/tls"
	"time"

	"golang.org/x/net/proxy"
	"guestgate/internal/upstream"
)

const ipv6ProbeTimeout = 5 * time.Second

// ProbeIPv6 checks the proxy's IPv6 egress in the background. The proxy
// endpoint may itself be IPv4. Like gonc-gui, use literal IPv6 targets and
// require at least one real DNS-over-TCP or TLS round trip.
func ProbeIPv6(parent context.Context, dialer proxy.ContextDialer) <-chan bool {
	result := make(chan bool, 1)
	go func() {
		ctx, cancel := context.WithTimeout(parent, ipv6ProbeTimeout)
		defer cancel()
		probe := make(chan bool, 4)
		for _, target := range []string{"[2001:4860:4860::8888]:53", "[2620:fe::fe]:53", "[2400:3200::1]:53"} {
			go func() {
				_, err := exchangeTCPDNS(ctx, dialer, target, rootNSQuery())
				probe <- err == nil
			}()
		}
		go func() {
			const target = "[2606:4700:4700::1111]:443"
			conn, err := dialer.DialContext(upstream.WithPurpose(ctx, "IPv6", target), "tcp", target)
			if err != nil {
				probe <- false
				return
			}
			defer conn.Close()
			client := tls.Client(conn, &tls.Config{ServerName: "cloudflare-dns.com"})
			probe <- client.HandshakeContext(ctx) == nil
		}()
		for range cap(probe) {
			select {
			case <-ctx.Done():
				result <- false
				return
			case ok := <-probe:
				if ok {
					result <- ctx.Err() == nil
					return
				}
			}
		}
		result <- false
	}()
	return result
}
