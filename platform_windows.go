package main

import (
	"context"
	"fmt"
	"github.com/wailsapp/wails/v2/pkg/options"
	winoptions "github.com/wailsapp/wails/v2/pkg/options/windows"
	"golang.org/x/sys/windows"
	_ "guestgate/assets/windows"
	"guestgate/internal/desktop"
	"guestgate/internal/gateway"
	"os"
	"path/filepath"
	"sync"
)

func platformLaunch() bool {
	if len(os.Args) == 2 && os.Args[1] == "--manager" {
		if err := gateway.ServeManager(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		return false
	}
	if len(os.Args) == 2 && os.Args[1] == "--worker" {
		if err := gateway.RunWorker(); err != nil {
			fmt.Println("错误 ·", err)
			os.Exit(1)
		}
		return false
	}
	if len(os.Args) > 1 && os.Args[1] == "--machine" {
		if err := gateway.ServeMachine(os.Args[2:]); err != nil {
			os.Exit(1)
		}
		return false
	}
	return true
}

func platformWindow(o *options.App) {
	class := fmt.Sprintf("GuestGate.Main.%d", os.Getpid())
	var firstShow sync.Once
	o.Width, o.Height, o.StartHidden = 640, 440, true
	o.Windows = &winoptions.Options{WindowClassName: class}
	// Previous versions ran WebView2 elevated. Keep its profile and locks
	// separate when a standard user opens the new UI.
	if !windows.GetCurrentProcessToken().IsElevated() {
		if dir, err := os.UserCacheDir(); err == nil {
			o.Windows.WebviewUserDataPath = filepath.Join(dir, "GuestGate", "WebView2")
		}
	}
	o.OnDomReady = func(ctx context.Context) { firstShow.Do(func() { desktop.ShowStartupWindow(ctx, class) }) }
}
