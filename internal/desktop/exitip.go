package desktop

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"guestgate/internal/settings"
	"guestgate/internal/upstream"
)

type exitInfo struct{ IP, Location, Source string }

type LocalProbeResult struct {
	Address, State, Detail string
}

type ExitPrompt struct {
	ID, VM, Server, IP, Location, Source string
	Switching, Pending, Mismatch         bool
	Observations                         []exitInfo
	Comparison                           string
	LocalSkipReason                      string
	Loopback, LAN                        *LocalProbeResult
}

type exitRequest struct {
	prompt ExitPrompt
	answer chan bool
}

func AttachWindow(a *App, ctx context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.windowCtx = ctx
	a.registerFileDrop(ctx)
	a.exitChanged = func() { runtime.EventsEmit(ctx, "guestgate:exit-confirmation") }
}

func (a *App) PendingExitConfirmation() *ExitPrompt {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closing || len(a.exitRequests) == 0 {
		return nil
	}
	prompt := a.exitRequests[0].prompt
	prompt.Observations = slices.Clone(prompt.Observations)
	return &prompt
}

func (a *App) AnswerExitConfirmation(id string, approved bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closing || len(a.exitRequests) == 0 || a.exitRequests[0].prompt.ID != id {
		return
	}
	if approved && a.exitRequests[0].prompt.Pending {
		return
	}
	select {
	case a.exitRequests[0].answer <- approved:
	default:
	}
}

type exitEvent struct {
	info            exitInfo
	loop, lan       *LocalProbeResult
	localSkipReason string
	err             error
}

// Show the first usable response while the remaining probes finish in this dialog.
func (a *App) checkExit(ctx context.Context, vm, raw, server string, switching bool, lookup func(context.Context, string) (exitInfo, error)) (bool, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	events := make(chan exitEvent, 8)
	if lookup != nil {
		info, err := lookup(ctx, raw)
		if err != nil {
			return false, err
		}
		events <- exitEvent{info: info}
		close(events)
	} else {
		up, err := upstream.Parse(raw)
		if err != nil {
			return false, err
		}
		cfg, err := settings.Load()
		if err != nil {
			return false, err
		}
		go surveyExits(ctx, up, cfg, events)
	}
	return a.confirmSurvey(ctx, vm, server, switching, events)
}
func (a *App) confirmSurvey(ctx context.Context, vm, server string, switching bool, events <-chan exitEvent) (bool, error) {
	req := &exitRequest{prompt: ExitPrompt{ID: cryptorand.Text(), VM: vm, Server: server, Switching: switching, Pending: true}, answer: make(chan bool, 1)}
	shown := false
	var failures error
	defer func() {
		if !shown {
			return
		}
		a.mu.Lock()
		i := slices.Index(a.exitRequests, req)
		a.exitRequests = slices.Delete(a.exitRequests, i, i+1)
		notify := a.exitChanged
		a.mu.Unlock()
		notify()
	}()
	for {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case approved := <-req.answer:
			if approved {
				a.activity.record(vm, "GuestGate", "已确认出口 "+req.prompt.IP+" · "+req.prompt.Location)
			}
			return approved, nil
		case event, ok := <-events:
			if !ok && !shown {
				return false, fmt.Errorf("经上游代理查询出口失败：%w", failures)
			}
			if event.err != nil {
				failures = errors.Join(failures, event.err)
				continue
			}
			a.mu.Lock()
			notify := a.exitChanged
			if notify == nil || a.closing || ctx.Err() != nil {
				a.mu.Unlock()
				return false, errors.New("出口确认已取消")
			}
			if !ok {
				req.prompt.Pending = false
				events = nil
			} else if event.localSkipReason != "" {
				req.prompt.LocalSkipReason = event.localSkipReason
			} else if event.loop != nil {
				req.prompt.Loopback = event.loop
			} else if event.lan != nil {
				req.prompt.LAN = event.lan
			} else {
				if !shown {
					req.prompt.IP, req.prompt.Location, req.prompt.Source = event.info.IP, event.info.Location, event.info.Source
					a.exitRequests = append(a.exitRequests, req)
					shown = true
				}
				req.prompt.Observations = append(req.prompt.Observations, event.info)
			}
			req.prompt.compare()
			a.mu.Unlock()
			if shown {
				notify()
			}
		}
	}
}

func (p *ExitPrompt) compare() {
	var cn, other []string
	for _, o := range p.Observations {
		if strings.HasSuffix(o.Source, ".cn") {
			cn = append(cn, o.IP)
		} else {
			other = append(other, o.IP)
		}
	}
	for _, ip := range cn {
		for _, foreign := range other {
			if ip != foreign {
				p.Mismatch = true
				p.Comparison = "不同站点看到的出口 IP 不一致，上游可能按规则分流或使用多个出口。"
				return
			}
		}
	}
	switch {
	case p.Pending:
		p.Comparison = "正在对比 .cn 与非 .cn 站点的出口…"
	case len(cn) == 0:
		p.Comparison = ".cn 站点未返回有效结果，未完成出口对比。"
	case len(other) == 0:
		p.Comparison = "非 .cn 站点未返回有效结果，未完成出口对比。"
	default:
		p.Comparison = "本次检测的 .cn 与非 .cn 站点出口一致。"
	}
}
