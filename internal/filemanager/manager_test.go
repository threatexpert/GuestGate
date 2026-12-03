package filemanager

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

type testGuest struct {
	net.Conn
	enc *json.Encoder
	dec *json.Decoder
}

func offer(t *testing.T) (*Manager, State) {
	t.Helper()
	m := new(Manager)
	state, err := m.Open(netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m, state
}

func dialTest(t *testing.T, m *Manager, addr string) net.Conn {
	t.Helper()
	c, ok, err := m.Dial(netip.MustParseAddrPort(addr).Port())
	if err != nil || !ok {
		t.Fatalf("dial: %v / %v", ok, err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

func tokenFromScript(t *testing.T, body []byte) string {
	t.Helper()
	match := regexp.MustCompile(`(?:\$defaultToken|DEFAULT_TOKEN)\s*=\s*'([A-Za-z0-9_-]+)'`).FindSubmatch(body)
	if len(match) != 2 {
		t.Fatal("missing script credential")
	}
	return string(match[1])
}

func issue(t *testing.T, m *Manager) string {
	t.Helper()
	token := rand.Text()
	if err := m.ActivateExport(sha256.Sum256([]byte(token))); err != nil {
		t.Fatal(err)
	}
	return token
}

func greet(t *testing.T, c net.Conn, token, want string) testGuest {
	t.Helper()
	g := testGuest{Conn: c, enc: json.NewEncoder(c), dec: json.NewDecoder(c)}
	if err := g.enc.Encode(map[string]any{"op": "hello", "token": token}); err != nil {
		t.Fatal(err)
	}
	var ack struct{ Op string }
	if err := g.dec.Decode(&ack); err != nil || ack.Op != want {
		t.Fatalf("handshake got %q, %v", ack.Op, err)
	}
	return g
}

func authenticatedGuest(t *testing.T, m *Manager, address string) testGuest {
	t.Helper()
	return greet(t, dialTest(t, m, address), issue(t, m), "ready")
}

func TestOnlyLatestScriptCanAuthorizeOneConnection(t *testing.T) {
	m, s := offer(t)
	obsolete, valid := issue(t, m), issue(t, m)
	if obsolete == valid {
		t.Fatal("credential reused")
	}
	for _, bad := range []string{"", obsolete, "unrelated"} {
		greet(t, dialTest(t, m, s.Address), bad, "denied")
	}
	if _, err := m.Do(t.Context(), Request{Op: "list"}); err == nil {
		t.Fatal("unverified request succeeded")
	}
	loser := dialTest(t, m, s.Address)
	psDownload := dialTest(t, m, s.DownloadAddress)
	pyDownload := dialTest(t, m, s.PythonDownloadAddress)
	greet(t, dialTest(t, m, s.Address), valid, "ready")
	for _, c := range []net.Conn{loser, psDownload, pyDownload} {
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatal("pending socket survived successful authorization", err)
		}
	}
	if state := m.State(); state.DownloadAddress != "" || state.PythonDownloadAddress != "" || !state.Connected {
		t.Fatal(state)
	}
	if _, _, err := m.Dial(netip.MustParseAddrPort(s.Address).Port()); err == nil {
		t.Fatal("authorized connection replay")
	}
	if err := m.ActivateExport(sha256.Sum256([]byte("fresh credential"))); err == nil {
		t.Fatal("issued a credential after authorization")
	}
	m.Close()
	fresh, err := m.Open(netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	greet(t, dialTest(t, m, fresh.Address), valid, "denied")
}

func TestMultiplexedRepliesBoundToRequest(t *testing.T) {
	m, s := offer(t)
	g := authenticatedGuest(t, m, s.Address)
	type result struct {
		r   Response
		err error
	}
	do := func(q Request) <-chan result {
		ch := make(chan result, 1)
		go func() { r, err := m.Do(t.Context(), q); ch <- result{r, err} }()
		return ch
	}
	read := do(Request{Op: "read", Transfer: "abc", Size: 3})
	var first, second wireRequest
	if err := g.dec.Decode(&first); err != nil || first.Op != "read" {
		t.Fatal(first, err)
	}
	list := do(Request{Op: "list"})
	if err := g.dec.Decode(&second); err != nil || second.Op != "list" {
		t.Fatal(second, err)
	}
	// A late control reply can be skipped without touching file data.
	if err := g.enc.Encode(wireReply{ID: 123456}); err != nil {
		t.Fatal(err)
	}
	if err := g.enc.Encode(wireReply{ID: second.ID, Response: Response{Entries: []Entry{{Name: "sub", Kind: "dir"}}}}); err != nil {
		t.Fatal(err)
	}
	if got := <-list; got.err != nil || len(got.r.Entries) != 1 || len(got.r.Data) != 0 {
		t.Fatal(got)
	}
	if err := g.enc.Encode(wireReply{ID: first.ID, Encoding: "raw", Response: Response{Size: 4}}); err != nil {
		t.Fatal(err)
	}
	if got := <-read; got.err == nil || len(got.r.Data) != 0 {
		t.Fatal("accepted oversized read", got)
	}
}

func TestCloseCancelsOutstandingAndUnsafePaths(t *testing.T) {
	m, s := offer(t)
	g := authenticatedGuest(t, m, s.Address)
	for _, path := range []string{"", "../outside", "/root", "a//b", "a/..", "X:stream", "a\\b"} {
		if _, err := m.Do(t.Context(), Request{Op: "delete", Path: path}); err == nil {
			t.Fatalf("unsafe path %q", path)
		}
	}
	ch := make(chan error, 1)
	go func() { _, err := m.Do(context.Background(), Request{Op: "list"}); ch <- err }()
	var req wireRequest
	if err := g.dec.Decode(&req); err != nil {
		t.Fatal(err)
	}
	m.Close()
	select {
	case err := <-ch:
		if err == nil {
			t.Fatal("closed request succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("request stuck after close")
	}
}

func TestDownloadIsOnlyFixedAttachments(t *testing.T) {
	m, s := offer(t)
	fetch := func(address, method, path string) (net.Conn, *http.Response) {
		t.Helper()
		c := dialTest(t, m, address)
		_, err := io.WriteString(c, method+" "+path+" HTTP/1.1\r\nHost: guestgate\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(c)
		r, err := http.ReadResponse(reader, &http.Request{Method: method})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Body.Close() })
		// A bodyless response is readable before the server releases its
		// connection slot. Wait for its close before making another request.
		if method == http.MethodHead || r.ContentLength == 0 {
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatalf("%s %s: expected connection close after %d, got %v", method, path, r.StatusCode, err)
			}
		}
		return c, r
	}
	for _, address := range []string{s.DownloadAddress, s.PythonDownloadAddress} {
		if _, r := fetch(address, "GET", "/../go.mod"); r.StatusCode != 404 {
			t.Fatal(r.StatusCode)
		}
		if _, r := fetch(address, "HEAD", "/"); r.StatusCode != 200 {
			t.Fatal(r.StatusCode)
		}
	}
	if _, r := fetch(s.PythonDownloadAddress, "GET", "/guestgate-files.ps1"); r.StatusCode != 404 {
		t.Fatal("PowerShell attachment available at Python address", r.StatusCode)
	}
	first, r := fetch(s.DownloadAddress, "GET", "/")
	if r.StatusCode != 200 || !strings.Contains(r.Header.Get("Content-Disposition"), "attachment;") {
		t.Fatal(r)
	}
	if _, other := fetch(s.PythonDownloadAddress, "GET", "/"); other.StatusCode != 409 {
		t.Fatal("competing attachment GET succeeded")
	}
	m.mu.Lock()
	pending := m.downloading
	m.mu.Unlock()
	if pending == nil {
		t.Fatal("first GET did not reserve the download")
	}
	first.Close()
	select {
	case <-pending.settled:
	case <-time.After(time.Second):
		t.Fatal("failed GET did not release reservation")
	}
	idle := dialTest(t, m, s.DownloadAddress)
	c, r := fetch(s.PythonDownloadAddress, "GET", "/")
	if r.StatusCode != 200 {
		t.Fatal("retry failed", r.StatusCode)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || int64(len(body)) != r.ContentLength {
		t.Fatal(len(body), err)
	}
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal(err)
	}
	if _, err := idle.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("idle request survived completed download", err)
	}
	if state := m.State(); state.DownloadAddress != "" || state.PythonDownloadAddress != "" || state.Address != s.Address {
		t.Fatal(state)
	}
	for _, address := range []string{s.DownloadAddress, s.PythonDownloadAddress} {
		if _, ok, _ := m.Dial(netip.MustParseAddrPort(address).Port()); ok {
			t.Fatal("download offer remained open", address)
		}
	}
	greet(t, dialTest(t, m, s.Address), tokenFromScript(t, body), "ready")
}

func TestAttachmentExpiryAndReopen(t *testing.T) {
	m, s := offer(t)
	ps := dialTest(t, m, s.DownloadAddress)
	py := dialTest(t, m, s.PythonDownloadAddress)
	m.mu.Lock()
	m.expiry.Reset(0)
	m.mu.Unlock()
	for _, c := range []net.Conn{ps, py} {
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatal("download connection survived expiry", err)
		}
	}
	if state := m.State(); state != (State{}) {
		t.Fatal("expired invitation", state)
	}
	fresh, err := m.Open(netip.MustParseAddr("192.0.2.2"))
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{fresh.DownloadAddress, fresh.PythonDownloadAddress} {
		download := dialTest(t, m, address)
		if _, err := io.WriteString(download, "HEAD / HTTP/1.1\r\nHost: guestgate\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		r, err := http.ReadResponse(bufio.NewReader(download), &http.Request{Method: http.MethodHead})
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatal("new invitation did not reopen both endpoints", r.StatusCode)
		}
	}
}

func TestBinaryUploadKeepsControlFramesAligned(t *testing.T) {
	m, s := offer(t)
	conn := dialTest(t, m, s.Address)
	enc := json.NewEncoder(conn)
	if err := enc.Encode(map[string]any{"op": "hello", "token": issue(t, m)}); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	header := func(v any) {
		t.Helper()
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(line, v); err != nil {
			t.Fatal(err)
		}
	}
	var greeting struct{ Op string }
	header(&greeting)
	if greeting.Op != "ready" {
		t.Fatal(greeting)
	}
	type outcome struct {
		res Response
		err error
	}
	do := func(req Request) <-chan outcome {
		done := make(chan outcome, 1)
		go func() { res, err := m.Do(t.Context(), req); done <- outcome{res, err} }()
		return done
	}
	ack := func(id uint64) {
		t.Helper()
		if err := enc.Encode(wireReply{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	opened := do(Request{Op: "writeOpen", Transfer: "t", Path: "x", Size: ChunkSize})
	var open wireRequest
	header(&open)
	ack(open.ID)
	if out := <-opened; out.err != nil {
		t.Fatal(out)
	}
	body := make([]byte, ChunkSize)
	for i := range body {
		body[i] = byte(i)
	}
	writing := do(Request{Op: "write", Transfer: "t", Data: body})
	var write wireRequest
	header(&write)
	if write.Op != "write" || write.Encoding != "raw" || write.Size != ChunkSize || write.Data != nil {
		t.Fatal(write)
	}
	listing := do(Request{Op: "list"})
	got := make([]byte, write.Size)
	if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(body, got) {
		t.Fatal("body corrupted", err)
	}
	var list wireRequest
	header(&list)
	if list.Op != "list" {
		t.Fatal(list)
	}
	ack(list.ID)
	if out := <-listing; out.err != nil {
		t.Fatal(out)
	}
	ack(write.ID)
	if out := <-writing; out.err != nil {
		t.Fatal(out)
	}
}

func TestUploadRejectsOversizedChunk(t *testing.T) {
	m, s := offer(t)
	authenticatedGuest(t, m, s.Address)
	if _, err := m.Do(t.Context(), Request{Op: "write", Transfer: "t", Data: make([]byte, ChunkSize+1)}); err == nil {
		t.Fatal("oversized write accepted")
	}
}

func TestRawDownloadBodyKeepsControlFramesAligned(t *testing.T) {
	for _, n := range []int{0, ChunkSize} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			m, s := offer(t)
			g := authenticatedGuest(t, m, s.Address)
			source := make([]byte, n)
			for i := range source {
				source[i] = byte(i)
			}
			received := make(chan Response, 1)
			go func() {
				r, err := m.Do(t.Context(), Request{Op: "read", Transfer: "r", Size: ChunkSize})
				if err != nil {
					t.Error(err)
				}
				received <- r
			}()
			var read, list wireRequest
			if err := g.dec.Decode(&read); err != nil {
				t.Fatal(err)
			}
			listed := make(chan error, 1)
			go func() { _, err := m.Do(t.Context(), Request{Op: "list"}); listed <- err }()
			if err := g.dec.Decode(&list); err != nil {
				t.Fatal(err)
			}
			var frames bytes.Buffer
			fmt.Fprintf(&frames, "{\"id\":%d,\"encoding\":\"raw\",\"size\":%d,\"eof\":true}\n", read.ID, n)
			frames.Write(source)
			fmt.Fprintf(&frames, "{\"id\":%d}\n", list.ID)
			if _, err := g.Write(frames.Bytes()); err != nil {
				t.Fatal(err)
			}
			if got := <-received; !bytes.Equal(source, got.Data) || !got.EOF {
				t.Fatal("raw download mismatch")
			}
			if err := <-listed; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCanceledReadDiscardsLateBody(t *testing.T) {
	m, s := offer(t)
	g := authenticatedGuest(t, m, s.Address)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := m.Do(ctx, Request{Op: "read", Transfer: "r", Size: 3}); done <- err }()
	var read, list wireRequest
	if err := g.dec.Decode(&read); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	go func() { _, err := m.Do(t.Context(), Request{Op: "list"}); done <- err }()
	if err := g.dec.Decode(&list); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(g, "{\"id\":%d,\"encoding\":\"raw\",\"size\":3}\n\x00\n\xff{\"id\":%d}\n", read.ID, list.ID); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRejectInvalidRawDownloadBeforeBody(t *testing.T) {
	for _, tc := range []struct {
		name, op, fields string
		unknown          bool
	}{
		{"unsolicited", "read", ",\"size\":1", true},
		{"mutation acknowledgement", "delete", ",\"size\":1", false},
		{"beyond read size", "read", ",\"size\":4", false},
		{"negative", "read", ",\"size\":-1", false},
		{"empty without eof", "read", ",\"size\":0", false},
		{"missing size", "read", ",\"eof\":true", false},
		{"body on error", "read", ",\"size\":1,\"error\":\"no\"", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, s := offer(t)
			g := authenticatedGuest(t, m, s.Address)
			q := Request{Op: "read", Transfer: "r", Size: 3}
			if tc.op == "delete" {
				q = Request{Op: "delete", Path: "f"}
			}
			done := make(chan error, 1)
			go func() { _, err := m.Do(t.Context(), q); done <- err }()
			var sent wireRequest
			if err := g.dec.Decode(&sent); err != nil {
				t.Fatal(err)
			}
			if tc.unknown {
				sent.ID++
			}
			if _, err := fmt.Fprintf(g, "{\"id\":%d,\"encoding\":\"raw\"%s}\n", sent.ID, tc.fields); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if !errors.Is(err, net.ErrClosed) {
					t.Fatalf("expected closed connection, got %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("waited for unauthorized body")
			}
		})
	}
}

func TestTruncatedRawDownload(t *testing.T) {
	m, s := offer(t)
	g := authenticatedGuest(t, m, s.Address)
	done := make(chan error, 1)
	go func() { _, err := m.Do(t.Context(), Request{Op: "read", Transfer: "r", Size: 16}); done <- err }()
	var read wireRequest
	if err := g.dec.Decode(&read); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(g, "{\"id\":%d,\"encoding\":\"raw\",\"size\":16}\nshort", read.ID); err != nil {
		t.Fatal(err)
	}
	g.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatal("accepted truncated read", err)
	}
}
