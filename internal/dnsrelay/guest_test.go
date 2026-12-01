package dnsrelay

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/threatexpert/flowrelay/socks5"
)

type guestPacketPipe struct{ net.Conn }

func (c guestPacketPipe) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}
func (c guestPacketPipe) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }

func testGuestFlow(ctx context.Context, fn func(context.Context, []byte) ([]byte, error)) (net.Conn, <-chan error) {
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeGuest(ctx, guestPacketPipe{server}, fn) }()
	return client, done
}

func TestGuestIdleDuringQuery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, cancelParent := range []bool{false, true} {
			ctx, stop := context.WithCancel(t.Context())
			cancelled := make(chan struct{})
			client, done := testGuestFlow(ctx, func(ctx context.Context, _ []byte) ([]byte, error) {
				<-ctx.Done()
				close(cancelled)
				return nil, ctx.Err()
			})
			if _, err := client.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			want := error(os.ErrDeadlineExceeded)
			if cancelParent {
				stop()
				want = context.Canceled
			} else {
				time.Sleep(GuestIdleTimeout)
			}
			if err := <-done; !errors.Is(err, want) {
				t.Fatalf("flow ended with %v, want %v", err, want)
			}
			select {
			case <-cancelled:
			default:
				t.Fatal("upstream exchange was left running")
			}
			stop()
			client.Close()
		}
	})
}

func TestGuestQueryAndReplyRenewIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		calls := 0
		client, done := testGuestFlow(t.Context(), func(ctx context.Context, q []byte) ([]byte, error) {
			calls++
			if q[0] == 1 {
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return q, nil
		})
		defer client.Close()
		if _, err := client.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Second)
		if _, err := client.Write([]byte{2}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Second)
		close(release)
		for i := byte(1); i <= 2; i++ {
			var b [1]byte
			if _, err := client.Read(b[:]); err != nil || b[0] != i {
				t.Fatalf("reply %d = %v, %v", i, b, err)
			}
		}
		synctest.Wait()
		time.Sleep(14 * time.Second)
		select {
		case err := <-done:
			t.Fatalf("reply did not renew idle period: %v", err)
		default:
		}
		time.Sleep(time.Second)
		if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) || calls != 2 {
			t.Fatalf("calls %d, flow ended with %v", calls, err)
		}
	})
}

func TestGuestBurstBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		client, done := testGuestFlow(t.Context(), func(ctx context.Context, q []byte) ([]byte, error) {
			if q[0] == 0 {
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return q, nil
		})
		written := make(chan error, 1)
		go func() {
			for i := byte(0); i < 12; i++ {
				if _, err := client.Write([]byte{i}); err != nil {
					written <- err
					return
				}
			}
			written <- nil
		}()
		synctest.Wait()
		select {
		case err := <-written:
			t.Fatalf("reader did not apply backpressure: %v", err)
		default:
		}
		close(release)
		for i := byte(0); i < 12; i++ {
			var b [1]byte
			if _, err := client.Read(b[:]); err != nil || b[0] != i {
				t.Fatalf("reply %d = %v, %v", i, b, err)
			}
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
		client.Close()
		<-done
	})
}

func TestGuestIdleWhileQueueFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, done := testGuestFlow(t.Context(), func(ctx context.Context, q []byte) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		defer client.Close()
		written := make(chan struct{})
		go func() {
			defer close(written)
			for i := 0; i < 12; i++ {
				if _, err := client.Write([]byte{byte(i)}); err != nil {
					return
				}
			}
		}()
		synctest.Wait()
		time.Sleep(GuestIdleTimeout)
		if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("saturated flow ended with %v", err)
		}
		<-written
	})
}

func TestCancelledExchangePreservesOtherWriters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		control, ctlPeer := net.Pipe()
		data, udpPeer := net.Pipe()
		defer ctlPeer.Close()
		defer udpPeer.Close()
		a := newDNSAssociation(control, data)
		finished := make(chan struct{})
		go func() { a.serve(ctx); close(finished) }()
		defer func() { stop(); <-finished }()
		target := netip.MustParseAddrPort("192.0.2.9:53")
		first, cancel := context.WithCancel(ctx)
		failed := make(chan error, 1)
		go func() { _, err := a.exchange(first, target, rootNSQuery()); failed <- err }()
		synctest.Wait() // first write has no reader and is blocked
		second := rootNSQuery()
		second[1] = 91
		type result struct {
			reply []byte
			err   error
		}
		answered := make(chan result, 1)
		go func() { reply, err := a.exchange(ctx, target, second); answered <- result{reply, err} }()
		synctest.Wait()
		cancel()
		if err := <-failed; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled write: %v", err)
		}
		buf := make([]byte, 512)
		n, err := udpPeer.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		_, msg, err := socks5.DecodeUDPPacket(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		msg[2] |= 0x80
		if _, err := udpPeer.Write(buf[:n]); err != nil {
			t.Fatal(err)
		}
		got := <-answered
		if got.err != nil || !bytes.Equal(got.reply[:2], second[:2]) {
			t.Fatalf("surviving transaction: %x, %v", got.reply, got.err)
		}
		a.mu.Lock()
		count := len(a.pending)
		a.mu.Unlock()
		if count != 0 {
			t.Fatalf("%d pending transactions leaked", count)
		}
	})
}

func TestGuestQueryBudgetIncludesQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		budget := make(chan time.Duration, 1)
		client, done := testGuestFlow(t.Context(), func(ctx context.Context, q []byte) ([]byte, error) {
			if q[0] == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if q[0] == 2 {
				deadline, _ := ctx.Deadline()
				budget <- deadline.Sub(start)
			}
			return nil, context.Canceled
		})
		for i := byte(1); i <= 3; i++ {
			if _, err := client.Write([]byte{i}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(10 * time.Second)
		}
		if got := <-budget; got != 10*time.Second+guestQueryTimeout {
			t.Fatalf("queued query deadline relative to start = %v", got)
		}
		client.Close()
		<-done
	})
}
