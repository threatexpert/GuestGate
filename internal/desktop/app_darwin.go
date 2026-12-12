package desktop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"guestgate/internal/filebridge"
	"guestgate/internal/fusion"
	"guestgate/internal/portmap"
	"guestgate/internal/profiles"
	"guestgate/internal/routing"
	"guestgate/internal/telemetry"
	"guestgate/internal/upstream"
)

var errFusionCleanup = errors.New("会话清理失败")

// WKWebView exposes the preferred language through navigator.language.
func systemLanguage() string { return "" }

type FusionVM struct {
	Path, Name, CurrentNetwork, GuestOSFamily string
	Encrypted, NeedsSwitch                    bool
	Network                                   string
}
type FusionStep struct{ Title, State, Detail string }
type FusionState struct {
	Stats                                     telemetry.SessionStats
	SessionID, Phase, Status, IsolatedNetwork string
	Running, ShowGuestHelp                    bool
	Steps                                     [5]FusionStep
}
type fusionSession struct {
	control  sync.Mutex
	input    io.Writer
	sequence uint64
	replies  map[uint64]chan fusion.LiveEvent
	done     chan struct{}
	state    FusionState
	cancel   context.CancelFunc
	waiting  time.Time
}
type App struct {
	drop                hostFileDrop
	transfers           map[transferKey]context.CancelFunc
	mu                  sync.Mutex
	closing, closeReady bool
	windowCtx           context.Context
	exitRequests        []*exitRequest
	exitChanged         func()
	activity            activityHistory
	sessions            map[string]*fusionSession
	pending             map[string]context.CancelFunc
	workers             sync.WaitGroup
}

func helper(op string, args ...string) (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return exec.Command(filepath.Join(filepath.Dir(exe), "..", "Helpers", "guestgate-fusion"), append([]string{op}, args...)...), nil
}
func callHelper(input []byte, op string, args ...string) ([]byte, error) {
	cmd, err := helper(op, args...)
	if err != nil {
		return nil, err
	}
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if e, ok := err.(*exec.ExitError); ok && len(e.Stderr) > 0 {
		return nil, errors.New(strings.TrimSpace(string(e.Stderr)))
	}
	return out, err
}
func (*App) LoadPreferences(vm string) (*profiles.Preferences, error) {
	out, err := callHelper(nil, "load", vm)
	if err != nil {
		return nil, err
	}
	var p *profiles.Preferences
	err = json.Unmarshal(out, &p)
	if err == nil && p != nil {
		p.RouteRules = routing.UpgradeSavedRules(p.RouteRules)
	}
	return p, err
}
func (*App) SavePreferences(vm string, p profiles.Preferences) error {
	if err := p.ValidateRoutes(); err != nil {
		return err
	}
	p.RESTPassword, p.RecordTraffic, p.RecordingRoot = "", false, ""
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = callHelper(b, "save", vm)
	return err
}
func describeVM(path string) FusionVM {
	vm := FusionVM{Path: path, Name: strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)), CurrentNetwork: "当前 Fusion 网络"}
	f, err := os.Open(path)
	if err != nil {
		return vm
	}
	defer f.Close()
	// VMX hints are display-only. Fusion verifies the single live NIC at attach.
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), 1024*1024)
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), "\"")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "displayname":
			if v != "" {
				vm.Name = v
			}
		case "encryption.keysafe", "encryption.encryptedkey":
			vm.Encrypted = true
		case "guestos":
			switch {
			case strings.Contains(strings.ToLower(v), "windows"):
				vm.GuestOSFamily = "windows"
			case strings.Contains(strings.ToLower(v), "linux"):
				vm.GuestOSFamily = "linux"
			}
		case "ethernet0.connectiontype":
			if v != "" {
				vm.CurrentNetwork = v
			}
		}
	}
	vm.NeedsSwitch = !strings.EqualFold(vm.CurrentNetwork, "hostonly")
	vm.Network = "VMnet1"
	return vm
}
func (a *App) Machines() ([]FusionVM, error) {
	out, err := callHelper(nil, "list")
	if err != nil {
		a.activity.record("", "错误", err.Error())
		return nil, err
	}
	var paths []string
	if err = json.Unmarshal(out, &paths); err != nil {
		return nil, err
	}
	vms := make([]FusionVM, 0, len(paths))
	for _, p := range paths {
		vms = append(vms, describeVM(p))
	}
	return vms, nil
}
func (a *App) States() map[string]FusionState {
	a.mu.Lock()
	defer a.mu.Unlock()
	result := make(map[string]FusionState, len(a.sessions))
	for vm, s := range a.sessions {
		state := s.state
		state.ShowGuestHelp = state.Phase == "starting" && !s.waiting.IsZero() && time.Since(s.waiting) >= 10*time.Second
		result[vm] = state
	}
	return result
}
func (a *App) StartVMWithHostAccess(vm, proxy, dns, rest string, allow bool) error {

	client, err := upstream.Parse(proxy)
	if err != nil {
		return err
	}
	dns, err = desktopDNS(dns)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(dns)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return errors.New("请输入有效的 IPv4 DNS 地址")
	}
	a.mu.Lock()
	if a.closing || a.pending[vm] != nil || (a.sessions[vm] != nil && a.sessions[vm].state.Running) {
		a.mu.Unlock()
		return errors.New("窗口正在关闭或虚拟机会话已启动")
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.pending[vm] = cancel
	a.mu.Unlock()
	defer func() { a.mu.Lock(); delete(a.pending, vm); a.mu.Unlock(); cancel() }()
	p, err := a.LoadPreferences(vm)
	if err != nil {
		return err
	}
	if p == nil {
		p = &profiles.Preferences{}
	}
	if _, err := portmap.Parse(p.PortMappings); err != nil {
		return err
	}
	if !p.SkipExitConfirmation {
		approved, err := a.checkExit(ctx, vm, proxy, client.Display(), false, nil)
		if err != nil || !approved {
			return err
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closing || ctx.Err() != nil {
		return errors.New("启动已取消")
	}
	life, stop := context.WithCancel(context.Background())
	s := &fusionSession{done: make(chan struct{}), cancel: stop, state: FusionState{SessionID: rand.Text(), Running: true, Phase: "starting", Status: "正在确认虚拟机和网卡"}}
	for i, title := range []string{"检查虚拟机与网卡", "创建专用隔离网络", "启动本地转发网关", "将网卡切换到隔离网络", "等待虚拟机接入"} {
		s.state.Steps[i] = FusionStep{Title: title, State: "pending"}
	}
	if allow {
		s.state.Steps[1].Title = "准备共享仅主机网络"
		s.state.Steps[3].Title = "将网卡接入 VMnet1"
	}
	s.state.Steps[0].State = "active"
	a.sessions[vm] = s
	a.workers.Add(1)
	go func() {
		defer a.workers.Done()
		defer close(s.done)
		err := a.runSession(life, vm, proxy, dns, allow, p, s)
		a.mu.Lock()
		defer a.mu.Unlock()
		stopped := life.Err() != nil
		stop()
		st := &s.state
		st.Phase, st.Status, st.Running = "stopped", "已停止代理，专用网线已断开", false
		if allow {
			st.Status = "已停止代理，网卡保留在共享仅主机网络"
		}
		stepStatus, kind := "cancelled", "GuestGate"
		if err != nil && (!stopped || errors.Is(err, errFusionCleanup)) {
			st.Phase, st.Status = "error", err.Error()
			stepStatus, kind = "failed", "错误"
		}
		for i := range st.Steps {
			if st.Steps[i].State == "active" {
				st.Steps[i].State = stepStatus
				st.Steps[i].Detail = st.Status
			}
		}
		a.activity.record(vm, kind, st.Status)
	}()
	return nil
}
func (a *App) runSession(ctx context.Context, vm, proxy, dns string, shared bool, prefs *profiles.Preferences, s *fusionSession) error {
	cmd, err := helper("session")
	if err != nil {
		return err
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var cleanupError string
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err = cmd.Start(); err != nil {
		return err
	}
	end := context.AfterFunc(ctx, func() { in.Close() })
	defer end()
	if err = json.NewEncoder(in).Encode(map[string]any{"AppProxy": prefs.AppProxy, "RouteRules": prefs.RouteRules, "VM": vm, "Proxy": proxy, "DNS": dns, "Shared": shared, "FakeIP": prefs.FakeIP, "EnableIPv6": prefs.EnableIPv6, "PortMappings": prefs.PortMappings}); err != nil {
		in.Close()
		cmd.Wait()
		return err
	}
	a.mu.Lock()
	s.input = in
	a.mu.Unlock()
	r := bufio.NewReader(out)
	for {
		header, body, readErr := filebridge.ReadFrame(r, 512*1024)
		if errors.Is(readErr, io.EOF) {
			break
		}
		var e struct {
			CleanupError string
			fusion.LiveEvent
			Stage           int
			Detail, Network string
		}
		if readErr != nil || json.Unmarshal(header, &e) != nil || e.Stage < 0 || e.Stage > 5 ||
			e.File.SetDownloadBody(body) != nil || (len(body) > 0 && (e.ID == 0 || e.Error != "")) {
			in.Close()
			io.Copy(io.Discard, out)
			cmd.Wait()
			return errors.New("Fusion 会话返回了无效的进度")
		}
		if e.PKI != "" {
			a.activity.record(vm, "PKI", e.PKI)
			continue
		}
		if e.CleanupError != "" {
			cleanupError = e.CleanupError
			continue
		}
		a.mu.Lock()
		st := &s.state
		if e.Stats != nil {
			st.Stats = *e.Stats
			a.mu.Unlock()
			continue
		}
		if e.ID != 0 {
			if reply := s.replies[e.ID]; reply != nil {
				reply <- e.LiveEvent
			}
			a.mu.Unlock()
			continue
		}
		if st.Phase != "stopping" && st.Phase != "ready" {
			for i := range st.Steps {
				if i < e.Stage {
					st.Steps[i].State = "done"
				} else if i == e.Stage {
					st.Steps[i].State = "active"
					st.Steps[i].Detail = e.Detail
				}
			}
			st.Status = e.Detail
			if !shared && e.Network != "" {
				st.IsolatedNetwork = e.Network
			}
			if e.Stage == 4 && s.waiting.IsZero() {
				s.waiting = time.Now()
			}
			if e.Stage == 5 {
				st.Phase = "ready"
				st.Steps[4].Title = "虚拟机已接入"
				st.Steps[4].Detail = e.Detail
			}
			a.activity.record(vm, "GuestGate", e.Detail)
		}
		a.mu.Unlock()
	}
	in.Close()
	err = cmd.Wait()
	if cleanupError != "" {
		return errors.Join(err, errFusionCleanup, errors.New(cleanupError))
	}
	if err != nil && stderr.Len() > 0 {
		return errors.New(strings.TrimSpace(stderr.String()))
	}
	if err == nil && ctx.Err() == nil {
		return errors.New("Fusion 会话意外结束")
	}
	return err
}
func (a *App) StopVM(vm string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c := a.pending[vm]; c != nil {
		c()
	}
	if s := a.sessions[vm]; s != nil && s.state.Running {
		s.state.Phase, s.state.Status = "stopping", "正在停止代理"
		s.cancel()
	}
	return nil
}
func (a *App) stopAllLocked() map[string]string {
	a.closing = true
	for _, c := range a.pending {
		c()
	}
	active := map[string]string{}
	for vm, s := range a.sessions {
		if s.state.Running {
			active[vm] = "正在释放专用网线"
			s.state.Phase, s.state.Status = "stopping", active[vm]
			s.cancel()
		}
	}
	return active
}
func BeforeClose(ctx context.Context, a *App) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closing {
		return !a.closeReady
	}
	active := a.stopAllLocked()
	if len(active) == 0 {
		a.closeReady = true
		return false
	}
	go func() {
		runtime.EventsEmit(ctx, "guestgate:closing", map[string]any{"Sessions": active, "Done": false})
		a.workers.Wait()
		a.mu.Lock()
		a.closeReady = true
		a.mu.Unlock()
		runtime.Quit(ctx)
	}()
	return true
}
func NewApp() (*App, func()) {
	a := &App{sessions: make(map[string]*fusionSession), pending: make(map[string]context.CancelFunc)}
	a.activity.record("", "GuestGate", "GuestGate 已启动")
	return a, func() { a.mu.Lock(); a.stopAllLocked(); a.mu.Unlock(); a.workers.Wait() }
}
