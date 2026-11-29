package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"guestgate/internal/fusion"
	"guestgate/internal/upstream"
)

func (a *App) fusionCommand(vm, id string, c fusion.Command) (fusion.LiveEvent, error) {
	a.mu.Lock()
	s := a.sessions[vm]
	a.mu.Unlock()
	if s == nil {
		return fusion.LiveEvent{}, errors.New("虚拟机会话已结束")
	}
	s.control.Lock()
	defer s.control.Unlock()
	a.mu.Lock()
	if a.closing || a.sessions[vm] != s || s.state.Phase != "ready" || s.state.SessionID != id || s.input == nil {
		a.mu.Unlock()
		return fusion.LiveEvent{}, errors.New("虚拟机会话已变更或尚未就绪")
	}
	s.sequence++
	c.ID = s.sequence
	ch := make(chan fusion.LiveEvent, 1)
	s.reply = ch
	in := s.input
	a.mu.Unlock()
	defer func() { a.mu.Lock(); s.reply = nil; a.mu.Unlock() }()
	b, err := json.Marshal(c)
	if err != nil {
		return fusion.LiveEvent{}, err
	}
	if len(b) > 48*1024 {
		return fusion.LiveEvent{}, errors.New("会话指令过长")
	}
	if _, err = in.Write(append(b, '\n')); err != nil {
		return fusion.LiveEvent{}, err
	}
	select {
	case res := <-ch:
		if res.Error != "" {
			return res, errors.New(res.Error)
		}
		return res, nil
	case <-s.done:
		return fusion.LiveEvent{}, errors.New("虚拟机会话已结束")
	}
}
func (a *App) ProbeUpstream(vm string) error {
	a.mu.Lock()
	s := a.sessions[vm]
	if s == nil {
		a.mu.Unlock()
		return errors.New("没有活动会话")
	}
	id := s.state.SessionID
	a.mu.Unlock()
	_, err := a.fusionCommand(vm, id, fusion.Command{Action: "probe"})
	return err
}
func (a *App) Connections(vm, id string, offset int, query, kind string) (*upstream.ConnectionPage, error) {
	r, err := a.fusionCommand(vm, id, fusion.Command{Action: "connections", Offset: offset, Query: query, Kind: kind})
	return r.Page, err
}
func (a *App) DisconnectConnection(vm, id string, conn uint64) error {
	_, err := a.fusionCommand(vm, id, fusion.Command{Action: "disconnect-one", ConnectionID: conn})
	return err
}
func (a *App) DisconnectConnections(vm, id string) error {
	_, err := a.fusionCommand(vm, id, fusion.Command{Action: "disconnect"})
	return err
}
func (a *App) SwitchUpstream(vm, id, raw string, verify bool) (bool, error) {
	c, err := upstream.Parse(raw)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.mu.Lock()
	s := a.sessions[vm]
	if a.closing || s == nil || s.state.SessionID != id || s.state.Phase != "ready" || a.pending[vm] != nil {
		a.mu.Unlock()
		return false, errors.New("会话已变更或有操作正在进行")
	}
	a.pending[vm] = cancel
	a.mu.Unlock()
	defer func() { a.mu.Lock(); delete(a.pending, vm); a.mu.Unlock() }()
	if verify {
		info, err := lookupExit(ctx, raw)
		if err != nil {
			return false, fmt.Errorf("新上游出口 IP 查询失败：%w", err)
		}
		approved, err := a.confirmExit(ctx, vm, c.Display(), info, true)
		if !approved || err != nil {
			return false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	_, err = a.fusionCommand(vm, id, fusion.Command{Action: "switch", Proxy: raw})
	return err == nil, err
}
