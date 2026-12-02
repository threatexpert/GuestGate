package filemanager

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	guestclients "guestgate/frontend/guest-clients"
)

type pendingAttachment struct {
	digest  [sha256.Size]byte
	settled chan struct{}
}

// Only the two bundled, user-visible client files can be downloaded. Requests
// cannot access host paths and do not contain commands to run the attachment.
func (m *Manager) serveAttachment(conn net.Conn, endpoint netip.AddrPort, rootKind string) {
	complete := false
	var download *pendingAttachment
	defer func() {
		m.mu.Lock()
		delete(m.requests, conn)
		if download != nil && m.downloading == download {
			m.downloading = nil
			if complete && m.selected == nil && m.address == endpoint && m.download.IsValid() {
				m.credential = download.digest
				m.closeDownloadsLocked()
			}
		}
		if download != nil {
			close(download.settled)
		}
		m.mu.Unlock()
		conn.Close()
	}()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	req, err := http.ReadRequest(bufio.NewReader(io.LimitReader(conn, 8192)))
	if err != nil {
		return
	}
	if (req.Method != http.MethodGet && req.Method != http.MethodHead) || req.ContentLength != 0 || len(req.TransferEncoding) != 0 {
		io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	var kind string
	switch {
	case req.RequestURI == "/":
		kind = rootKind
	case req.RequestURI == "/guestgate-files.py":
		kind = "python"
	case req.RequestURI == "/guestgate-files.ps1" && rootKind == "powershell":
		kind = "powershell"
	default:
		io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	token := rand.Text()
	data, name, err := guestclients.Script(kind, endpoint, token)
	if err != nil {
		return
	}
	if req.Method == http.MethodGet {
		m.mu.Lock()
		available := m.download.IsValid() && m.requests[conn] && m.downloading == nil
		if available {
			download = &pendingAttachment{digest: sha256.Sum256([]byte(token)), settled: make(chan struct{})}
			m.downloading = download
		}
		m.mu.Unlock()
		if !available {
			io.WriteString(conn, "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
	}
	_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"%s\"\r\nContent-Length: %d\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n", name, len(data))
	if err == nil && req.Method == http.MethodGet {
		n, err := conn.Write(data)
		complete = err == nil && n == len(data)
	}
}
