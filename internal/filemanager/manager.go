package filemanager

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

type State struct {
	Address               string `json:"address"`
	DownloadAddress       string `json:"downloadAddress"`
	PythonDownloadAddress string `json:"pythonDownloadAddress"`
	Connected             bool   `json:"connected"`
}

const requestTimeout = 20 * time.Second

type pendingRequest struct {
	// A positive limit records the exact amount the host asked the guest to read.
	readLimit int64
	reply     chan wireReply
}

type peer struct {
	conn    net.Conn
	out     chan []byte
	done    chan struct{}
	pending map[uint64]pendingRequest
	nextID  uint64
}

type Manager struct {
	mu             sync.Mutex
	address        netip.AddrPort
	download       netip.AddrPort
	pythonDownload netip.AddrPort
	expiry         *time.Timer
	peers          map[*peer]bool
	selected       *peer
	requests       map[net.Conn]bool // in-progress script attachment responses
	downloading    *pendingAttachment
	credential     [sha256.Size]byte
}

func random(n int64) (int64, error) {
	value, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return 0, err
	}
	return value.Int64(), nil
}

func (m *Manager) Open(gateway netip.Addr) (State, error) { return m.OpenExcept(gateway, 0) }
func (m *Manager) OpenExcept(gateway netip.Addr, reserved uint16) (State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.address.IsValid() {
		return m.state(), nil
	}
	if !gateway.Is4() || !gateway.IsGlobalUnicast() {
		return State{}, errors.New("虚拟网关 IPv4 地址不可用")
	}
	var endpoints [3]netip.AddrPort
	for i := 0; i < len(endpoints); {
		offset, err := random(16384)
		if err != nil {
			return State{}, err
		}
		addr := netip.AddrPortFrom(gateway, uint16(49152+offset))
		if addr.Port() != reserved && !slices.Contains(endpoints[:i], addr) {
			endpoints[i] = addr
			i++
		}
	}
	m.address, m.download, m.pythonDownload = endpoints[0], endpoints[1], endpoints[2]
	m.peers = make(map[*peer]bool)
	m.requests = make(map[net.Conn]bool)
	var timer *time.Timer
	timer = time.AfterFunc(5*time.Minute, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.expiry == timer && m.selected == nil {
			m.closeLocked()
		}
	})
	m.expiry = timer
	return m.state(), nil
}

func (m *Manager) state() State {
	s := State{Connected: m.selected != nil}
	if m.address.IsValid() {
		s.Address = m.address.String()
	}
	if m.download.IsValid() {
		s.DownloadAddress = m.download.String()
		s.PythonDownloadAddress = m.pythonDownload.String()
	}
	return s
}

func (m *Manager) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state()
}

// Dial is called only for packets to the selected VM's virtual gateway IP.
// No OS listener is created. All blocking I/O is outside the VM event loop.
func (m *Manager) Dial(port uint16) (net.Conn, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.address.IsValid() {
		return nil, false, nil
	}
	if m.download.IsValid() && (port == m.download.Port() || port == m.pythonDownload.Port()) {
		if len(m.requests) >= 4 {
			return nil, true, errors.New("脚本下载请求过多，请稍后重试")
		}
		end, local := net.Pipe()
		m.requests[local] = true
		rootKind := "powershell"
		if port == m.pythonDownload.Port() {
			rootKind = "python"
		}
		go m.serveAttachment(local, m.address, rootKind)
		return end, true, nil
	}
	if port != m.address.Port() {
		return nil, false, nil
	}
	if m.selected != nil || len(m.peers) >= 8 {
		return nil, true, errors.New("文件连接入口暂不可用")
	}
	end, local := net.Pipe()
	p := &peer{conn: local, out: make(chan []byte, 32), done: make(chan struct{}), pending: make(map[uint64]pendingRequest)}
	m.peers[p] = true
	go m.readLoop(p)
	go m.writeLoop(p)
	return end, true, nil
}

// closePeer is idempotent. Closing a net.Pipe unblocks pending reads and writes.
func (m *Manager) closePeer(p *peer) {
	if !m.peers[p] {
		return
	}
	delete(m.peers, p)
	close(p.done)
	p.conn.Close()
}

func (m *Manager) closeLocked() {
	if m.expiry != nil {
		m.expiry.Stop()
		m.expiry = nil
	}
	for p := range m.peers {
		m.closePeer(p)
	}
	m.closeDownloadsLocked()
	m.selected = nil
	m.downloading = nil
	m.credential = [sha256.Size]byte{}
	m.address = netip.AddrPort{}
}

func (m *Manager) closeDownloadsLocked() {
	m.download, m.pythonDownload = netip.AddrPort{}, netip.AddrPort{}
	for c := range m.requests {
		c.Close()
	}
}

func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closeLocked()
}

func (m *Manager) drop(p *peer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.selected == p {
		m.closeLocked()
	} else {
		m.closePeer(p)
	}
}

// A script credential authorizes exactly one connection for this invitation.
func (m *Manager) authenticate(p *peer, token string) bool {
	if token == "" {
		return false
	}
	digest := sha256.Sum256([]byte(token))
	m.mu.Lock()
	// A client can receive the last HTTP body byte before the serving goroutine
	// commits the token. Only a holder of that in-flight token waits for the result.
	if download := m.downloading; download != nil && subtle.ConstantTimeCompare(digest[:], download.digest[:]) == 1 {
		m.mu.Unlock()
		select {
		case <-download.settled:
		case <-p.done:
			return false
		}
		m.mu.Lock()
	}
	defer m.mu.Unlock()
	if !m.peers[p] || m.selected != nil || subtle.ConstantTimeCompare(digest[:], m.credential[:]) != 1 {
		return false
	}
	m.credential = [sha256.Size]byte{}
	m.selected = p
	m.expiry.Stop()
	m.expiry = nil
	m.closeDownloadsLocked()
	for other := range m.peers {
		if other != p {
			m.closePeer(other)
		}
	}
	p.conn.SetReadDeadline(time.Time{})
	p.out <- []byte("{\"op\":\"ready\"}\n")
	return true
}

func (m *Manager) readLoop(p *peer) {
	defer m.drop(p)
	p.conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	r := bufio.NewReaderSize(p.conn, maxFrame)
	line, err := r.ReadSlice('\n')
	var hello struct {
		Op, Token string
	}
	if err != nil || !validFrame(line) || len(line) > 1024 || json.Unmarshal(line, &hello) != nil || hello.Op != "hello" {
		return
	}
	if !m.authenticate(p, hello.Token) {
		p.conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = p.conn.Write([]byte("{\"op\":\"denied\"}\n"))
		return
	}
	for {
		line, err := r.ReadSlice('\n')
		if err != nil || !validFrame(line) {
			return
		}
		reply := wireReply{Response: Response{Size: -1}}
		if json.Unmarshal(line, &reply) != nil || reply.ID == 0 {
			return
		}
		m.mu.Lock()
		if m.selected != p {
			m.mu.Unlock()
			return
		}
		request := p.pending[reply.ID]
		delete(p.pending, reply.ID)
		m.mu.Unlock()

		if reply.Encoding != "" {
			// Validate the host's original read grant before allocating or consuming
			// file bytes. An unknown body cannot be parsed as a later JSON header.
			if reply.Encoding != "raw" || request.readLimit == 0 || reply.Error != "" ||
				reply.Size < 0 || reply.Size > request.readLimit || (reply.Size == 0 && !reply.EOF) {
				return
			}
			p.conn.SetReadDeadline(time.Now().Add(15 * time.Second))
			if request.reply == nil {
				// A canceled read may have been in flight. Drain just its authorized
				// bytes to preserve framing for browsing and other transfers.
				_, err = r.Discard(int(reply.Size))
			} else {
				reply.Data = make([]byte, reply.Size)
				_, err = io.ReadFull(r, reply.Data)
			}
			if err != nil {
				return
			}
			p.conn.SetReadDeadline(time.Time{})
		}
		if request.reply != nil {
			request.reply <- reply
		}
	}
}

// Canceling a read can race its reply header. Keep only its byte allowance
// for one request timeout, so a late body can be discarded without allocation.
func (m *Manager) cancelRequest(p *peer, id uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	request, found := p.pending[id]
	if !found {
		return
	}
	if request.readLimit == 0 {
		delete(p.pending, id)
		return
	}
	request.reply = nil
	p.pending[id] = request
	time.AfterFunc(requestTimeout, func() {
		m.mu.Lock()
		delete(p.pending, id)
		m.mu.Unlock()
	})
}

func (m *Manager) writeLoop(p *peer) {
	defer m.drop(p)
	for {
		select {
		case <-p.done:
			return
		case data := <-p.out:
			p.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
			if _, err := p.conn.Write(data); err != nil {
				return
			}
		}
	}
}

func (m *Manager) Do(ctx context.Context, req Request) (Response, error) {
	if !req.valid() {
		return Response{}, errors.New("文件管理请求无效")
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	m.mu.Lock()
	p := m.selected
	if p == nil {
		m.mu.Unlock()
		return Response{}, errors.New("当前没有已连接的文件客户端")
	}
	if len(p.pending) >= 24 {
		m.mu.Unlock()
		return Response{}, errors.New("文件管理请求过多，请稍后重试")
	}
	p.nextID++
	id := p.nextID
	header := wireRequest{ID: id, Request: req}
	if req.Op == "write" {
		header.Encoding, header.Size = "raw", int64(len(req.Data))
	}
	data, err := json.Marshal(header)
	if err != nil {
		m.mu.Unlock()
		return Response{}, err
	}
	// One queue entry owns both header and body, so directory requests cannot
	// interleave with a write body, even if the caller cancels or reuses its buffer.
	data = append(data, '\n')
	data = append(data, req.Data...)
	ch := make(chan wireReply, 1)
	select {
	case p.out <- data:
		request := pendingRequest{reply: ch}
		if req.Op == "read" {
			request.readLimit = req.Size
		}
		p.pending[id] = request
	default:
		m.mu.Unlock()
		return Response{}, errors.New("文件连接正忙，请稍后重试")
	}
	m.mu.Unlock()
	select {
	case msg := <-ch:
		if err := ctx.Err(); err != nil {
			return Response{}, err
		}
		return checkedResponse(req, msg)
	case <-ctx.Done():
		m.cancelRequest(p, id)
		return Response{}, ctx.Err()
	case <-p.done:
		return Response{}, net.ErrClosed
	}
}
