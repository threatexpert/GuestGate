package desktop

import (
	"context"
	"errors"
	"guestgate/internal/filebridge"
	"guestgate/internal/fusion"
	"guestgate/internal/traffic"
	"guestgate/internal/upstream"
)

func (a *App) fusionCommand(vm, id string, c fusion.Command) (fusion.LiveEvent, error) {
	return a.fusionCommandContext(context.Background(), vm, id, c)
}
func (a *App) fusionCommandContext(ctx context.Context, vm, id string, c fusion.Command) (fusion.LiveEvent, error) {
	if err := ctx.Err(); err != nil {
		return fusion.LiveEvent{}, err
	}

	a.mu.Lock()
	s := a.sessions[vm]
	if a.closing || s == nil || s.state.Phase != "ready" || s.state.SessionID != id || s.input == nil {
		a.mu.Unlock()
		return fusion.LiveEvent{}, errors.New("虚拟机会话已变更或尚未就绪")
	}
	s.sequence++
	c.ID = s.sequence
	ch := make(chan fusion.LiveEvent, 1)
	if s.replies == nil {
		s.replies = make(map[uint64]chan fusion.LiveEvent)
	}
	s.replies[c.ID] = ch
	in := s.input
	a.mu.Unlock()
	defer func() { a.mu.Lock(); delete(s.replies, c.ID); a.mu.Unlock() }()
	s.control.Lock()
	err := filebridge.WriteFrame(in, "", c, c.File.UploadBody(c.Action), 48*1024)
	s.control.Unlock()
	if err != nil {
		return fusion.LiveEvent{}, err
	}
	select {
	case res := <-ch:
		if res.Error != "" {
			return res, errors.New(res.Error)
		}
		return res, nil
	case <-ctx.Done():
		return fusion.LiveEvent{}, ctx.Err()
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
func (a *App) TrafficAnalysis(vm, id string, q traffic.Query) (*traffic.Page, error) {
	r, err := a.fusionCommand(vm, id, fusion.Command{Action: "traffic", TrafficQuery: q})
	return r.Traffic, err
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
		approved, err := a.checkExit(ctx, vm, raw, c.Display(), true, nil)
		if err != nil || !approved {
			return false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	_, err = a.fusionCommand(vm, id, fusion.Command{Action: "switch", Proxy: raw})
	return err == nil, err
}

func (a *App) updatePortMappings(vm, id, raw string) error {
	_, err := a.fusionCommand(vm, id, fusion.Command{Action: "port-mappings", PortMappings: raw})
	return err
}

func (a *App) updateRoutingRules(vm, id, raw string) error {
	_, err := a.fusionCommand(vm, id, fusion.Command{Action: "routing-rules", RouteRules: raw})
	return err
}

func (a *App) fileCommand(ctx context.Context, vm, id string, c filebridge.Command) (*filebridge.Result, error) {
	r, err := a.fusionCommandContext(ctx, vm, id, fusion.Command{Action: "file-manager", File: &c})
	if err == nil && r.File == nil {
		return nil, errors.New("无效的文件管理应答")
	}
	return r.File, err
}
