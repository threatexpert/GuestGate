//go:build windows || darwin

package desktop

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"guestgate/internal/routing"
	"guestgate/internal/traffic"
)

func (*App) RoutingLists(raw string) (routing.Lists, error)  { return routing.ReadLists(raw) }
func (*App) RoutingText(lists routing.Lists) (string, error) { return lists.Text() }

func (a *App) routingWindow() (context.Context, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.windowCtx == nil || a.closing {
		return nil, errors.New("窗口尚未就绪")
	}
	return a.windowCtx, nil
}

var routingFiles = []runtime.FileFilter{{DisplayName: "GuestGate (*.txt)", Pattern: "*.txt"}}

func (a *App) ImportRoutingRules() (*routing.Lists, error) {
	raw, err := a.importListText()
	if raw == nil || err != nil {
		return nil, err
	}
	lists, err := routing.ReadLists(*raw)
	return &lists, err
}
func (*App) NormalizeTrafficHidden(raw string) (string, error) { return traffic.NormalizeHidden(raw) }
func (a *App) ImportTrafficHidden() (*string, error) {
	raw, err := a.importListText()
	if raw == nil || err != nil {
		return nil, err
	}
	s, err := traffic.NormalizeHidden(*raw)
	return &s, err
}
func (a *App) importListText() (*string, error) {
	ctx, err := a.routingWindow()
	if err != nil {
		return nil, err
	}
	path, err := runtime.OpenFileDialog(ctx, runtime.OpenDialogOptions{Filters: routingFiles})
	if err != nil || path == "" {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, routing.MaxTextSize+1))
	if err != nil {
		return nil, err
	}
	raw := string(data)
	return &raw, nil
}

func (a *App) ExportRoutingRules(lists routing.Lists) (bool, error) {
	raw, err := lists.Text()
	if err != nil {
		return false, err
	}
	return a.exportListText(raw, "GuestGate-rules.txt")
}
func (a *App) ExportTrafficHidden(raw string) (bool, error) {
	s, err := traffic.NormalizeHidden(raw)
	if err != nil {
		return false, err
	}
	return a.exportListText(s, "GuestGate-hidden.txt")
}
func (a *App) exportListText(raw, filename string) (bool, error) {
	ctx, err := a.routingWindow()
	if err != nil {
		return false, err
	}
	path, err := runtime.SaveFileDialog(ctx, runtime.SaveDialogOptions{DefaultFilename: filename, Filters: routingFiles, CanCreateDirectories: true})
	if err != nil || path == "" {
		return false, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".guestgate-rules-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(raw)
	closeErr := f.Close()
	if err != nil {
		return false, err
	}
	if closeErr != nil {
		return false, closeErr
	}
	err = os.Rename(f.Name(), path)
	return err == nil, err
}
