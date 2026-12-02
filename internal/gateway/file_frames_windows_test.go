package gateway

import (
	"bufio"
	"bytes"
	"testing"

	"guestgate/internal/filebridge"
	"guestgate/internal/filemanager"
)

func TestFileChunksAcrossWorkerPipe(t *testing.T) {
	payload := make([]byte, filemanager.ChunkSize)
	for i := range payload {
		payload[i] = byte(i)
	}
	cmd := WorkerCommand{Action: "file-manager", File: &filebridge.Command{Action: "request", Request: filemanager.Request{Op: "write", Transfer: "x", Data: payload}}}
	reply := WorkerEvent{RequestID: 1, Reply: &ControlResult{File: &filebridge.Result{Response: filemanager.Response{Data: payload, EOF: true}}}}
	var stream bytes.Buffer
	if err := filebridge.WriteFrame(&stream, "", cmd, cmd.File.UploadBody(cmd.Action), 48*1024); err != nil {
		t.Fatal(err)
	}
	if err := writeWorkerEvent(&stream, reply); err != nil {
		t.Fatal(err)
	}
	if err := writeWorkerEvent(&stream, WorkerEvent{VM: "test"}); err != nil {
		t.Fatal(err)
	}

	// Inspect the bytes independently of the decoder. An inline JSON blob,
	// quoted body, or escaped newline would fail this check.
	wire := stream.Bytes()
	for range 2 {
		header, tail, ok := bytes.Cut(wire, []byte{'\n'})
		if !ok || !bytes.HasPrefix(header, []byte("@524288 {")) || len(header) > 2048 ||
			len(tail) < len(payload) || !bytes.Equal(tail[:len(payload)], payload) {
			t.Fatal("expected a small header followed by verbatim file bytes")
		}
		wire = tail[len(payload):]
	}
	reader := bufio.NewReaderSize(&stream, 127)
	decoded, err := readWorkerCommand(reader)
	if err != nil || decoded.File == nil || !bytes.Equal(decoded.File.Request.Data, payload) {
		t.Fatal("worker upload corrupted", err)
	}
	event, err := ReadWorkerEvent(reader)
	if err != nil || event.Reply == nil || event.Reply.File == nil || !event.Reply.File.Response.EOF || !bytes.Equal(event.Reply.File.Response.Data, payload) {
		t.Fatal("desktop download corrupted", err)
	}
	status, err := ReadWorkerEvent(reader)
	if err != nil || status.VM != "test" {
		t.Fatal("lost control message after file body", err)
	}
}

func TestWorkerRejectsUnexpectedFileBody(t *testing.T) {
	for _, line := range []string{
		"@1 {\"Action\":\"stop\"}\nx",
		"{\"Action\":\"file-manager\",\"File\":{\"Action\":\"request\",\"Request\":{\"op\":\"write\",\"data\":\"YQ==\"}}}\n",
	} {
		if _, err := readWorkerCommand(bufio.NewReader(bytes.NewBufferString(line))); err == nil {
			t.Fatal("invalid worker frame accepted")
		}
	}
	if _, err := ReadWorkerEvent(bufio.NewReader(bytes.NewBufferString("@1 {\"VM\":\"guest\"}\nx"))); err == nil {
		t.Fatal("body accepted on VM status")
	}
}
