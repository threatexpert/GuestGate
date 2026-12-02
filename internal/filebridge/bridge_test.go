package filebridge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"guestgate/internal/filemanager"
)

type outcome struct {
	Result
	err error
}

func TestDialogGenerationsDoNotSharePermissions(t *testing.T) {
	var b Bridge
	t.Cleanup(b.Close)
	send := func(c Command) <-chan outcome {
		ch := make(chan outcome, 1)
		b.Dispatch(context.Background(), netip.MustParseAddr("192.0.2.1"), &c, func(r Result, e error) { ch <- outcome{r, e} })
		return ch
	}
	receive := func(ch <-chan outcome) outcome {
		t.Helper()
		select {
		case r := <-ch:
			return r
		case <-time.After(time.Second):
			t.Fatal("desktop command blocked after manager change")
			return outcome{}
		}
	}
	open := receive(send(Command{Action: "open"}))
	if open.err != nil {
		t.Fatal(open.err)
	}
	id := open.State.ID
	conn, matched, err := b.Dial(netip.MustParseAddrPort(open.State.Address).Port())
	if err != nil || !matched {
		t.Fatal(matched, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	read, write := json.NewDecoder(conn), json.NewEncoder(conn)
	token := rand.Text()
	digest := sha256.Sum256([]byte(token))
	if exported := receive(send(Command{Action: "activate-export", ID: id, Digest: digest[:]})); exported.err != nil {
		t.Fatal(exported.err)
	}
	if err := write.Encode(map[string]any{"op": "hello", "token": token}); err != nil {
		t.Fatal(err)
	}
	var ready struct{ Op string }
	if err := read.Decode(&ready); err != nil || ready.Op != "ready" {
		t.Fatal(ready, err)
	}
	pending := send(Command{ID: id, Action: "request", Request: filemanager.Request{Op: "list"}})
	var req struct{ Op string }
	if err := read.Decode(&req); err != nil || req.Op != "list" {
		t.Fatal(req, err)
	}
	// An unanswered guest RPC must not occupy the VM event loop.
	fresh := receive(send(Command{Action: "open"}))
	if fresh.err != nil || fresh.State.ID == id || fresh.State.Connected {
		t.Fatal(fresh)
	}
	if receive(pending).err == nil {
		t.Fatal("old outstanding request succeeded")
	}
	for _, action := range []string{"close", "state", "activate-export", "request"} {
		if res := receive(send(Command{ID: id, Action: action, Digest: digest[:]})); res.err == nil {
			t.Fatalf("accepted old %s command", action)
		}
	}
	alive := receive(send(Command{ID: fresh.State.ID, Action: "state"}))
	if alive.err != nil || alive.State.Address != fresh.State.Address {
		t.Fatal(alive)
	}
}
