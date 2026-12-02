package filemanager

import (
	"bufio"
	"crypto/sha256"
	"io"
	"testing"
)

func TestExportCannotReplaceCredentialDuringScriptDownload(t *testing.T) {
	m, s := offer(t)
	old := "previously-saved-script"
	if err := m.ActivateExport(sha256.Sum256([]byte(old))); err != nil {
		t.Fatal(err)
	}
	if err := m.ActivateExport([sha256.Size]byte{}); err == nil {
		t.Fatal("empty credential activated")
	}
	c := dialTest(t, m, s.DownloadAddress)
	if _, err := io.WriteString(c, "GET /guestgate-files.py HTTP/1.1\r\nHost: guest\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if header, err := bufio.NewReader(c).ReadString('\n'); err != nil || header != "HTTP/1.1 200 OK\r\n" {
		t.Fatal("download did not start", header, err)
	}
	// Leave the body unread so the GET has not committed its credential.
	if err := m.ActivateExport(sha256.Sum256([]byte("new export"))); err == nil {
		t.Fatal("export replaced credential during script download")
	}
	c.Close()
	greet(t, dialTest(t, m, s.Address), old, "ready")
}
