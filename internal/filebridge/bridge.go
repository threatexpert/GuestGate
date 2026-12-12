// Package filebridge routes desktop requests to one explicitly opened guest
// file manager. The VM event loop owns Dispatch and Close; Dial is concurrent.
package filebridge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"guestgate/internal/filemanager"
	"net"
	"net/netip"
	"sync"
)

type Command struct {
	Action  string
	ID      string
	Digest  []byte `json:",omitempty"`
	Request filemanager.Request
}

type State struct {
	ID string `json:"id"`
	filemanager.State
}

type Result struct {
	State    State
	Response filemanager.Response
}

type Bridge struct {
	ReservedPort uint16
	mu           sync.RWMutex
	id           string
	current      *filemanager.Manager
	pending      chan struct{}
}

func (b *Bridge) Dial(port uint16) (net.Conn, bool, error) {
	b.mu.RLock()
	m := b.current
	b.mu.RUnlock()
	if m == nil {
		return nil, false, nil
	}
	return m.Dial(port)
}

func (b *Bridge) Close() {
	b.mu.Lock()
	m := b.current
	b.current = nil
	b.id = ""
	b.mu.Unlock()
	if m != nil {
		m.Close()
	}
}

// Do must run off the VM frame loop: its reply arrives via that same loop.
func (b *Bridge) Dispatch(ctx context.Context, ip netip.Addr, c *Command, reply func(Result, error)) {
	var r Result
	if c == nil {
		reply(r, errors.New("缺少文件管理指令"))
		return
	}
	if c.Action == "open" {
		b.Close()
		m := new(filemanager.Manager)
		state, err := m.OpenExcept(ip, b.ReservedPort)
		if err != nil {
			reply(r, err)
			return
		}
		b.mu.Lock()
		b.id, b.current = rand.Text(), m
		if b.pending == nil {
			b.pending = make(chan struct{}, 12)
		}
		r.State = State{b.id, state}
		b.mu.Unlock()
		reply(r, nil)
		return
	}
	if c.ID == "" || c.ID != b.id || b.current == nil {
		reply(r, errors.New("文件管理会话已结束"))
		return
	}
	m := b.current
	switch c.Action {
	case "close":
		b.Close()
	case "state":
		r.State = State{b.id, m.State()}
	case "activate-export":
		if len(c.Digest) != sha256.Size {
			reply(r, errors.New("文件连接凭据无效"))
			return
		}
		if err := m.ActivateExport([sha256.Size]byte(c.Digest)); err != nil {
			reply(r, err)
			return
		}
	case "request":
		slots := b.pending
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				response, err := m.Do(ctx, c.Request)
				reply(Result{Response: response}, err)
			}()
		default:
			reply(r, errors.New("文件管理正忙，请重试"))
		}
		return
	default:
		reply(r, errors.New("未知的文件管理指令"))
		return
	}
	reply(r, nil)
}
