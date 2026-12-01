package dnsrelay

import (
	"bytes"
	"context"
	"net"
	"os"
	"sync"
	"time"

	"github.com/threatexpert/flowrelay"
)

// GuestIdleTimeout is the guest-side UDP port 53 policy for both platforms.
const GuestIdleTimeout = 15 * time.Second
const guestQueryTimeout = 26 * time.Second

// StartGuestSession also applies the DNS idle policy to port 53 flows that
// use ordinary UDP forwarding (for example through a FakeIP mapping).
func StartGuestSession(ctx context.Context, cfg flowrelay.Config) (*flowrelay.Session, error) {
	// v1.0.0 has no per-port policy. Its custom DNS handler still uses ServeGuest.
	if policy, ok := any(&cfg).(interface {
		SetUDPIdleTimeout(uint16, time.Duration) error
	}); ok {
		if err := policy.SetUDPIdleTimeout(53, GuestIdleTimeout); err != nil {
			return nil, err
		}
	}
	return flowrelay.Start(ctx, cfg)
}

type guestQuery struct {
	message  []byte
	from     net.Addr
	deadline time.Time
}

// ServeGuest forwards one guest UDP DNS flow. The callback handles one query
// at a time and must honor its context. Closing this flow only closes guest.
func ServeGuest(parent context.Context, guest net.PacketConn, exchange func(context.Context, []byte) ([]byte, error)) error {
	ctx, cancel := context.WithCancelCause(parent)
	var mu sync.Mutex
	last := time.Now()
	touch := func() { mu.Lock(); last = time.Now(); mu.Unlock() }

	// A saturated reader may be waiting for queue space instead of reading
	// the socket. The idle timer must be able to interrupt either wait.
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		defer guest.Close()
		timer := time.NewTimer(GuestIdleTimeout)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				mu.Lock()
				remaining := time.Until(last.Add(GuestIdleTimeout))
				if remaining <= 0 {
					cancel(os.ErrDeadlineExceeded)
				}
				mu.Unlock()
				if remaining <= 0 {
					return
				}
				timer.Reset(remaining)
			}
		}
	}()

	readDone := make(chan struct{})
	queries := make(chan guestQuery, 4)
	go func() {
		defer close(readDone)
		buf := make([]byte, 65535)
		for ctx.Err() == nil {
			n, from, err := guest.ReadFrom(buf)
			if err != nil {
				cancel(err)
				return
			}
			touch()
			q := guestQuery{message: bytes.Clone(buf[:n]), from: from, deadline: time.Now().Add(guestQueryTimeout)}
			// Wait for space and leave subsequent datagrams in the guest
			// socket's receive buffer. Only observed traffic renews idle.
			select {
			case queries <- q:
			case <-ctx.Done():
				return
			}
		}
	}()
	defer func() { cancel(nil); <-closed; <-readDone }()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case q := <-queries:
			if !time.Now().Before(q.deadline) {
				continue
			}
			queryCtx, stop := context.WithDeadline(ctx, q.deadline)
			reply, err := exchange(queryCtx, q.message)
			stop()
			if err != nil || ctx.Err() != nil {
				continue
			}
			if _, err := guest.WriteTo(reply, q.from); err != nil {
				return err
			}
			touch()
		}
	}
	return context.Cause(ctx)
}
