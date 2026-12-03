package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"guestgate/internal/filebridge"
	"guestgate/internal/filemanager"
)

// Exercise the Swift relay with the same Go encoder and reader as the desktop.
// Keep stdin open between frames: a header reader that waits to fill its
// buffer would deadlock before echoing even the first acknowledgement.
func TestSwiftIPCReader(t *testing.T) {
	compiler, err := exec.LookPath("swiftc")
	if err != nil {
		t.Skip("Swift compiler unavailable")
	}
	dir := t.TempDir()
	driver := filepath.Join(dir, "main.swift")
	const source = `import Foundation
import Darwin
struct Failure: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}
let reader = IPCReader(.standardInput)
do {
    while let header = try reader.header(limit: 512 * 1024 + 8) {
        try FileHandle.standardOutput.write(contentsOf: reader.frame(header: header))
    }
} catch {
    FileHandle.standardError.write(Data("\(error)\n".utf8))
    exit(1)
}
`
	if err := os.WriteFile(driver, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "relay")
	if out, err := exec.CommandContext(t.Context(), compiler, "../../native/macos/IPCReader.swift", driver, "-o", exe).CombinedOutput(); err != nil {
		t.Fatalf("compile Swift relay: %v, %s", err, out)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("Swift relay: %v, stderr: %s", err, &stderr)
		}
	}()
	reader := bufio.NewReader(out)
	data := make([]byte, filemanager.ChunkSize)
	for i := range data {
		data[i] = byte(i)
	}
	for id, body := range [][]byte{nil, data, []byte{0, '\n', 255}, nil} {
		if err := filebridge.WriteFrame(in, "", id, body, 1024); err != nil {
			t.Fatalf("write frame %d: %v", id, err)
		}
		line, result, err := filebridge.ReadFrame(reader, 1024)
		var echoed int
		if err != nil || json.Unmarshal(line, &echoed) != nil || echoed != id || !bytes.Equal(result, body) {
			t.Fatalf("frame %d: %v, got %d bytes", id, err, len(result))
		}
	}
}
