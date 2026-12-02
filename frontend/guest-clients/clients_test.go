//go:build integration

package guestclients_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	guestclients "guestgate/frontend/guest-clients"
	"guestgate/internal/filemanager"
)

// These optional tests exercise the shipped scripts, including their interpreters'
// JSON handling. The loopback socket bridges the child into the same virtual
// connection used by the guest gateway in production.
func TestGuestClients(t *testing.T) {
	for _, program := range []string{"python3", "powershell", "pwsh"} {
		t.Run(program, func(t *testing.T) {
			exe, err := exec.LookPath(program)
			if program == "python3" && (err != nil || runtime.GOOS == "windows") {
				if candidate, e := exec.LookPath("python"); e == nil {
					exe, err = candidate, nil
				}
			}
			if err != nil {
				t.Skipf("%s is unavailable", program)
			}
			for _, mode := range []string{"embedded", "folder", "override"} {
				t.Run(mode, func(t *testing.T) {
					dir, err := filepath.EvalSymlinks(t.TempDir())
					if err != nil {
						t.Fatal(err)
					}
					for i := range 70 {
						if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%02d.txt", i)), nil, 0600); err != nil {
							t.Fatal(err)
						}
					}
					if runtime.GOOS != "windows" {
						if err := os.WriteFile(filepath.Join(dir, "unportable:name"), nil, 0600); err != nil {
							t.Fatal(err)
						}
					}
					startClient(t, exe, program, dir, mode)
				})
			}
		})
	}
}

func startClient(t *testing.T, exe, program, dir, mode string) {
	t.Helper()
	var manager filemanager.Manager
	defer manager.Close()
	state, err := manager.Open(netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
	kind := "powershell"
	args := []string{"-NoProfile", "-File"}
	if program == "python3" {
		kind, args = "python", []string{"-B"}
	}
	filename, err := guestclients.Filename(kind)
	if err != nil {
		t.Fatal(err)
	}
	address := state.DownloadAddress
	if kind == "python" {
		address = state.PythonDownloadAddress
	}
	body := downloadClient(t, &manager, address, filename)
	tokenName, gatewayName, portName := "$defaultToken", "$defaultGateway", "$defaultPort"
	if kind == "python" {
		tokenName, gatewayName, portName = "DEFAULT_TOKEN", "DEFAULT_GATEWAY", "DEFAULT_PORT"
	}
	matches := regexp.MustCompile(regexp.QuoteMeta(tokenName) + `\s*=\s*'([A-Za-z0-9_-]+)'`).FindSubmatch(body)
	if len(matches) != 2 {
		t.Fatal("session token assignment missing")
	}
	token := string(matches[1])
	if mode == "override" {
		// A deliberately stale default must not take precedence over the argument.
		body = bytes.Replace(body, matches[0], []byte(tokenName+" = 'stale-client-session-token'"), 1)
	} else {
		// The child runs on the host, so route the downloaded script's VM
		// gateway endpoint to the loopback bridge without changing its token.
		virtualEndpoint := netip.MustParseAddrPort(state.Address)
		for _, setting := range []struct{ name, before, after string }{
			{gatewayName, fmt.Sprintf("'%s'", virtualEndpoint.Addr()), fmt.Sprintf("'%s'", endpoint.Addr())},
			{portName, fmt.Sprint(virtualEndpoint.Port()), fmt.Sprint(endpoint.Port())},
		} {
			assignment := regexp.MustCompile(regexp.QuoteMeta(setting.name) + `\s*=\s*` + regexp.QuoteMeta(setting.before))
			if len(assignment.FindAll(body, 2)) != 1 {
				t.Fatalf("%s: expected one assignment to %s", filename, setting.name)
			}
			body = assignment.ReplaceAllLiteral(body, []byte(setting.name+" = "+setting.after))
		}
	}
	virtual, ok, err := manager.Dial(netip.MustParseAddrPort(state.Address).Port())
	if err != nil || !ok {
		t.Fatalf("virtual dial: %v", err)
	}
	defer virtual.Close()
	script := filepath.Join(t.TempDir(), filename)
	if err := os.WriteFile(script, body, 0600); err != nil {
		t.Fatal(err)
	}
	args = append(args, script)
	switch mode {
	case "folder":
		folderArg := "-Folder"
		if kind == "python" {
			folderArg = "--folder"
		}
		args = append(args, folderArg, dir)
	case "override":
		args = append(args, endpoint.Addr().String(), fmt.Sprint(endpoint.Port()), dir)
		tokenArg := "-Token"
		if kind == "python" {
			tokenArg = "--token"
		}
		args = append(args, tokenArg, token)
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = dir
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
		if t.Failed() {
			t.Log(output.String())
		}
	}()
	listener.SetDeadline(time.Now().Add(8 * time.Second))
	socket, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	go func() { io.Copy(socket, virtual); socket.Close() }()
	go func() { io.Copy(virtual, socket); virtual.Close() }()
	until := time.Now().Add(5 * time.Second)
	for !manager.State().Connected {
		if time.Now().After(until) {
			t.Fatal("pairing timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
	request := func(req filemanager.Request) filemanager.Response {
		t.Helper()
		r, err := manager.Do(ctx, req)
		if err != nil {
			t.Fatalf("%s: %v", req.Op, err)
		}
		return r
	}
	finishClient := func(root string) {
		t.Helper()
		manager.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
		log := strings.ReplaceAll(output.String(), "\r\n", "\n")
		if strings.Contains(log, token) {
			t.Fatal("session token appeared in client output")
		}
		for _, msg := range []string{"Sharing for this GuestGate session: " + root + "\n", "Connected.", "Session closed."} {
			if !strings.Contains(log, msg) {
				t.Fatalf("missing terminal message %q", msg)
			}
		}
	}
	if mode == "embedded" {
		root := "/"
		if runtime.GOOS == "windows" {
			root = "C:\\"
		}
		request(filemanager.Request{Op: "list"})
		// The test's temporary directory may live on another Windows volume.
		if strings.EqualFold(filepath.VolumeName(root), filepath.VolumeName(dir)) {
			rel, err := filepath.Rel(root, filepath.Join(dir, "00.txt"))
			if err != nil || !filepath.IsLocal(rel) {
				t.Fatalf("cannot address test fixture relative to root: %v", err)
			}
			request(filemanager.Request{Op: "readOpen", Transfer: "fixture", Path: filepath.ToSlash(rel)})
			request(filemanager.Request{Op: "finish", Transfer: "fixture"})
		}
		finishClient(root)
		return
	}
	page := request(filemanager.Request{Op: "list"})
	if len(page.Entries) != 64 || page.Cursor == "" {
		t.Fatal("unexpected first page", len(page.Entries))
	}
	page = request(filemanager.Request{Op: "list", Cursor: page.Cursor})
	if len(page.Entries) != 6 || page.Cursor != "" {
		t.Fatal("unexpected last page", len(page.Entries))
	}
	checkFileBoundary(t, ctx, &manager, dir)
	body = make([]byte, 2*filemanager.ChunkSize+257)
	for i := range body {
		body[i] = byte(i)
	}
	const name = "test file.bin"
	request(filemanager.Request{Op: "writeOpen", Transfer: "test", Path: name, Size: int64(len(body))})
	for i := 0; i < len(body); i += filemanager.ChunkSize {
		request(filemanager.Request{Op: "write", Transfer: "test", Offset: int64(i), Data: body[i:min(i+filemanager.ChunkSize, len(body))]})
	}
	request(filemanager.Request{Op: "finish", Transfer: "test"})
	info := request(filemanager.Request{Op: "readOpen", Transfer: "test", Path: name})
	if info.Size != int64(len(body)) {
		t.Fatalf("incorrect file size %d", info.Size)
	}
	var received []byte
	for len(received) < len(body) {
		remaining := len(body) - len(received)
		reply := request(filemanager.Request{Op: "read", Transfer: "test", Offset: int64(len(received)), Size: filemanager.ChunkSize})
		if len(reply.Data) != min(filemanager.ChunkSize, remaining) || reply.EOF != (remaining <= filemanager.ChunkSize) {
			t.Fatalf("incorrect read at %d: %d bytes, EOF %v", len(received), len(reply.Data), reply.EOF)
		}
		received = append(received, reply.Data...)
	}
	request(filemanager.Request{Op: "finish", Transfer: "test"})
	if !bytes.Equal(received, body) {
		t.Fatal("binary content changed")
	}
	request(filemanager.Request{Op: "readOpen", Transfer: "empty", Path: "00.txt"})
	if empty := request(filemanager.Request{Op: "read", Transfer: "empty", Size: filemanager.ChunkSize}); len(empty.Data) != 0 || !empty.EOF {
		t.Fatal("missing zero-length EOF")
	}
	request(filemanager.Request{Op: "finish", Transfer: "empty"})
	if _, err := manager.Do(ctx, filemanager.Request{Op: "writeOpen", Transfer: "duplicate", Path: name}); err == nil {
		t.Fatal("existing file may be overwritten")
	}
	request(filemanager.Request{Op: "delete", Path: name})
	if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
		t.Fatal("file not deleted", err)
	}
	const folder, existing = "uploads", "notes.tmp"
	work := filepath.Join(dir, folder)
	if err := os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, existing), []byte("notes"), 0600); err != nil {
		t.Fatal(err)
	}
	request(filemanager.Request{Op: "writeOpen", Transfer: "interrupted", Path: folder + "/unfinished", Size: 123})
	entries, err := os.ReadDir(work)
	if err != nil || len(entries) != 2 {
		t.Fatal("expected one user file and one active upload", entries, err)
	}
	for _, entry := range entries {
		if entry.Name() == existing {
			continue
		}
		if filepath.Ext(entry.Name()) != ".tmp" {
			t.Fatalf("unexpected temporary filename %q", entry.Name())
		}
		lookup := entry.Name()
		if runtime.GOOS == "windows" {
			lookup = strings.ToUpper(lookup)
		}
		if _, err := manager.Do(ctx, filemanager.Request{Op: "readOpen", Transfer: "peek", Path: folder + "/" + lookup}); err == nil {
			t.Fatal("active staging file opened")
		}
		if _, err := manager.Do(ctx, filemanager.Request{Op: "delete", Path: folder + "/" + lookup}); err == nil {
			t.Fatal("active staging file deleted")
		}
	}
	page = request(filemanager.Request{Op: "list", Path: folder})
	if len(page.Entries) != 1 || page.Entries[0].Name != existing {
		t.Fatal("unexpected visible files", page.Entries)
	}
	request(filemanager.Request{Op: "readOpen", Transfer: "user-file", Path: folder + "/" + existing})
	if data := request(filemanager.Request{Op: "read", Transfer: "user-file", Size: 5}).Data; string(data) != "notes" {
		t.Fatalf("could not read genuine .tmp file: %q", data)
	}
	request(filemanager.Request{Op: "finish", Transfer: "user-file"})
	request(filemanager.Request{Op: "abort", Transfer: "interrupted"})
	request(filemanager.Request{Op: "writeOpen", Transfer: "interrupted", Path: folder + "/unfinished", Size: 123})
	finishClient(dir)
	entries, err = os.ReadDir(work)
	if err != nil || len(entries) != 1 || entries[0].Name() != existing {
		t.Fatal("unexpected files after cancellation and disconnect", entries, err)
	}
}

func downloadClient(t *testing.T, manager *filemanager.Manager, address, filename string) []byte {
	t.Helper()
	conn, matched, err := manager.Dial(netip.MustParseAddrPort(address).Port())
	if err != nil || !matched {
		t.Fatalf("dial virtual download endpoint: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	req, err := http.NewRequest(http.MethodGet, "http://"+address, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("downloading %s: %s", filename, resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || int64(len(body)) != resp.ContentLength {
		t.Fatalf("incomplete script download: got %d/%d bytes, %v", len(body), resp.ContentLength, err)
	}
	return body
}

func checkFileBoundary(t *testing.T, ctx context.Context, manager *filemanager.Manager, root string) {
	t.Helper()
	reject := func(req filemanager.Request) {
		t.Helper()
		if _, err := manager.Do(ctx, req); err == nil {
			t.Fatalf("accepted unsafe %s %q", req.Op, req.Path)
		}
	}
	for _, path := range []string{"../outside", "/absolute", "nested/../outside", "C:/device", "item:stream", "a\\b"} {
		reject(filemanager.Request{Op: "writeOpen", Transfer: "escape", Path: path})
	}
	outside := t.TempDir()
	const original = "keep"
	file := filepath.Join(outside, "outside.txt")
	if err := os.WriteFile(file, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Logf("directory symlinks unavailable: %v", err)
	} else {
		reject(filemanager.Request{Op: "list", Path: "linked"})
		reject(filemanager.Request{Op: "delete", Path: "linked/outside.txt"})
		reject(filemanager.Request{Op: "readOpen", Transfer: "escape", Path: "linked/outside.txt"})
		if b, err := os.ReadFile(file); err != nil || string(b) != original {
			t.Fatalf("outside data changed: %v", err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "kept"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "kept", "child"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	reject(filemanager.Request{Op: "delete", Path: "kept"})
	if runtime.GOOS == "windows" {
		for _, path := range []string{"NUL", "con.txt", "folder."} {
			reject(filemanager.Request{Op: "writeOpen", Transfer: "device", Path: path})
		}
	}
}
