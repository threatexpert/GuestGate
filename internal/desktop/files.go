//go:build windows || darwin

package desktop

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	guestclients "guestgate/frontend/guest-clients"
	"guestgate/internal/filebridge"
	"guestgate/internal/filemanager"
)

func (a *App) fileControl(vm, session, id, action string) (filebridge.State, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := a.fileCommand(ctx, vm, session, filebridge.Command{ID: id, Action: action})
	if err != nil {
		return filebridge.State{}, err
	}
	return r.State, nil
}

func (a *App) FileOpen(vm, session string) (filebridge.State, error) {
	return a.fileControl(vm, session, "", "open")
}
func (a *App) FileState(vm, session, id string) (filebridge.State, error) {
	return a.fileControl(vm, session, id, "state")
}
func (a *App) FileClose(vm, session, id string) error {
	a.FileCancel(vm, session, id)
	_, err := a.fileControl(vm, session, id, "close")
	return err
}
func (a *App) FileCancel(vm, session, id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if cancel := a.transfers[transferKey{vm, session, id}]; cancel != nil {
		cancel()
	}
}

type transferKey struct{ vm, session, id string }

type fileDialog struct {
	app             *App
	vm, session, id string
}

func (d fileDialog) request(ctx context.Context, req filemanager.Request) (filemanager.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	r, err := d.app.fileCommand(ctx, d.vm, d.session, filebridge.Command{Action: "request", ID: d.id, Request: req})
	if err != nil {
		return filemanager.Response{}, err
	}
	return r.Response, nil
}

func (a *App) FileList(vm, session, id, dir, cursor string) (filemanager.Response, error) {
	return (fileDialog{a, vm, session, id}).request(context.Background(), filemanager.Request{Op: "list", Path: dir, Cursor: cursor})
}
func (a *App) FileDelete(vm, session, id, name string) error {
	_, err := (fileDialog{a, vm, session, id}).request(context.Background(), filemanager.Request{Op: "delete", Path: name})
	return err
}

func (d fileDialog) startTransfer() (window, ctx context.Context, release func(), err error) {
	a := d.app
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.windowCtx == nil || a.closing {
		return nil, nil, nil, errors.New("窗口尚未就绪")
	}
	if a.transfers == nil {
		a.transfers = make(map[transferKey]context.CancelFunc)
	}
	key := transferKey{d.vm, d.session, d.id}
	if a.transfers[key] != nil {
		return nil, nil, nil, errors.New("已有传输正在进行")
	}
	ctx, cancel := context.WithCancel(a.windowCtx)
	a.transfers[key] = cancel
	return a.windowCtx, ctx, func() { cancel(); a.mu.Lock(); delete(a.transfers, key); a.mu.Unlock() }, nil
}

// The drop token refers to a path supplied by the host drop handler. No guest
// reply or file-transfer method supplies a host filesystem path.
type hostFileDrop struct {
	token, source string
	expires       time.Time
}

func (a *App) registerFileDrop(win context.Context) {
	runtime.OnFileDrop(win, func(x, y int, paths []string) {
		drop := hostFileDrop{}
		if len(paths) == 1 && filepath.IsAbs(paths[0]) {
			drop = hostFileDrop{rand.Text(), paths[0], time.Now().Add(15 * time.Second)}
		}
		a.mu.Lock()
		a.drop = drop
		a.mu.Unlock()
		runtime.EventsEmit(win, "guestgate:file-drop", map[string]any{"x": x, "y": y, "count": len(paths), "token": drop.token})
	})
}

func (a *App) FileUploadDrop(vm, session, id, dir, token string) (bool, error) {
	a.mu.Lock()
	drop := a.drop
	if token == "" || token != drop.token || time.Now().After(drop.expires) {
		a.mu.Unlock()
		return false, errors.New("请重新拖入文件")
	}
	a.drop = hostFileDrop{}
	a.mu.Unlock()
	return (fileDialog{a, vm, session, id}).upload(dir, drop.source)
}

func (a *App) FileUpload(vm, session, id, dir string) (bool, error) {
	return (fileDialog{a, vm, session, id}).upload(dir, "")
}
func (d fileDialog) upload(dir, source string) (bool, error) {
	win, ctx, release, err := d.startTransfer()
	if err != nil {
		return false, err
	}
	defer release()
	if source == "" {
		source, err = runtime.OpenFileDialog(win, runtime.OpenDialogOptions{})
	}
	if source == "" || err != nil {
		return false, err
	}
	f, err := os.Open(source)
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("请选择普通文件")
	}
	name := filepath.Base(source)
	if !safeHostName(name) {
		return false, errors.New("文件名无效")
	}
	target := name
	if dir != "" {
		target = dir + "/" + name
	}
	err = d.transfer(ctx, win, target, info.Size(), f, nil)
	return err == nil, err
}

func (a *App) FileDownload(vm, session, id, remote string, expectedSize int64) (bool, error) {
	if expectedSize < 0 || !fs.ValidPath(remote) || !safeHostName(path.Base(remote)) || strings.ContainsAny(remote, "\\:") {
		return false, errors.New("文件名无效")
	}
	d := fileDialog{a, vm, session, id}
	win, ctx, release, err := d.startTransfer()
	if err != nil {
		return false, err
	}
	defer release()
	target, err := runtime.SaveFileDialog(win, runtime.SaveDialogOptions{DefaultFilename: path.Base(remote), CanCreateDirectories: true})
	if target == "" || err != nil {
		return false, err
	}
	err = writeNewFile(ctx, target, func(f *os.File) error { return d.transfer(ctx, win, remote, expectedSize, nil, f) })
	return err == nil, err
}

// safeHostName checks the guest-supplied suggestion before it ever reaches a
// native dialog. Apply Windows component rules even on a macOS host.
func safeHostName(name string) bool {
	if name == "" || len(name) > 255 || !filepath.IsLocal(name) || strings.TrimRight(name, " .") != name ||
		strings.ContainsAny(name, "/\\:<>\"|?*") || strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return false
	}
	stem, _, _ := strings.Cut(strings.ToUpper(name), ".")
	stem = strings.TrimRight(stem, " ")
	switch stem {
	case "CON", "NUL", "AUX", "PRN", "CONIN$", "CONOUT$":
		return false
	}
	for _, prefix := range []string{"COM", "LPT"} {
		if n, ok := strings.CutPrefix(stem, prefix); ok && n != "" && strings.Contains("123456789¹²³", n) && len([]rune(n)) == 1 {
			return false
		}
	}
	return true
}

// A failed or canceled download only removes its own temporary file. The
// final move is atomic and refuses an existing destination, even if it was
// created after the native dialog closed.
func writeNewFile(ctx context.Context, target string, write func(*os.File) error) error {
	if !filepath.IsAbs(target) || filepath.Clean(target) != target || !safeHostName(filepath.Base(target)) {
		return errors.New("本机保存路径无效")
	}
	if _, err := os.Lstat(target); err == nil {
		return errors.New("本机已有同名文件，请另选文件名")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(target), "tmp-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = write(f); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return publishNewFile(f.Name(), target)
}

func (a *App) ExportFileClient(vm, session, id, kind string) error {
	name, err := guestclients.Filename(kind)
	if err != nil {
		return err
	}
	a.mu.Lock()
	win := a.windowCtx
	a.mu.Unlock()
	if win == nil {
		return errors.New("窗口尚未就绪")
	}
	target, err := runtime.SaveFileDialog(win, runtime.SaveDialogOptions{DefaultFilename: name, CanCreateDirectories: true})
	if target == "" || err != nil {
		return err
	}
	state, err := a.FileState(vm, session, id)
	if err != nil {
		return err
	}
	endpoint, err := netip.ParseAddrPort(state.Address)
	if err != nil || state.Connected {
		return errors.New("文件连接邀请已结束")
	}
	return saveFileClient(win, target, kind, endpoint, func(digest []byte) error {
		ctx, cancel := context.WithTimeout(win, 10*time.Second)
		defer cancel()
		_, err := a.fileCommand(ctx, vm, session, filebridge.Command{Action: "activate-export", ID: id, Digest: digest})
		return err
	})
}

func saveFileClient(ctx context.Context, target, kind string, endpoint netip.AddrPort, activate func([]byte) error) error {
	token := rand.Text()
	script, _, err := guestclients.Script(kind, endpoint, token)
	if err != nil {
		return err
	}
	if err := writeNewFile(ctx, target, func(f *os.File) error {
		_, err := f.Write(script)
		return err
	}); err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(token))
	if err := activate(digest[:]); err != nil {
		return fmt.Errorf("脚本已保存，但未能确认激活。请重新导出或重新打开文件管理。%w", err)
	}
	return nil
}

func (d fileDialog) transfer(ctx, window context.Context, remote string, size int64, src, dst *os.File) error {
	notify := func(done int64, speed float64) {
		runtime.EventsEmit(window, "guestgate:file-progress", map[string]any{"vm": d.vm, "session": d.session, "id": d.id, "name": path.Base(remote), "done": done, "total": size, "speed": speed})
	}
	return transferFile(ctx, remote, size, src, dst, d.request, notify)
}

func transferFile(ctx context.Context, remote string, size int64, src, dst *os.File, request func(context.Context, filemanager.Request) (filemanager.Response, error), notify func(int64, float64)) (err error) {
	token := rand.Text()
	op := "readOpen"
	if src != nil {
		op = "writeOpen"
	}
	defer func() {
		if err != nil {
			cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			request(cleanup, filemanager.Request{Op: "abort", Transfer: token})
		}
	}()
	var offset, previous int64
	last := time.Now()
	progress := func(force bool) {
		now := time.Now()
		elapsed := now.Sub(last)
		if !force && elapsed < 200*time.Millisecond {
			return
		}
		speed := float64(0)
		if elapsed > 0 {
			speed = float64(offset-previous) / elapsed.Seconds()
		}
		notify(offset, speed)
		previous, last = offset, now
	}
	progress(true)
	open, err := request(ctx, filemanager.Request{Op: op, Path: remote, Size: size, Transfer: token})
	if err != nil {
		return err
	}
	if src == nil && size != open.Size {
		return errors.New("文件大小已改变，请刷新目录后重试")
	}
	chunkLimit := min(int64(filemanager.ChunkSize), size)
	var buf []byte
	if src != nil {
		buf = make([]byte, chunkLimit)
	}
	for offset < size {
		if err := ctx.Err(); err != nil {
			return err
		}
		length := min(chunkLimit, size-offset)
		req := filemanager.Request{Op: "read", Transfer: token, Offset: offset, Size: length}
		if src != nil {
			if _, err := io.ReadFull(src, buf[:length]); err != nil {
				return err
			}
			req.Op, req.Data = "write", buf[:length]
		}
		response, err := request(ctx, req)
		if err != nil {
			return err
		}
		if dst != nil {
			length = int64(len(response.Data))
			if length == 0 || length > req.Size {
				return io.ErrUnexpectedEOF
			}
			if _, err = dst.Write(response.Data); err != nil {
				return err
			}
		}
		offset += length
		progress(false)
	}
	if src != nil {
		info, statErr := src.Stat()
		if statErr != nil {
			return statErr
		}
		if info.Size() != size {
			return errors.New("传输期间文件大小已改变")
		}
	}
	_, err = request(ctx, filemanager.Request{Op: "finish", Transfer: token})
	if err == nil {
		progress(true)
	}
	return err
}
