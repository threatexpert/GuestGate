package main

import (
	"context"
	"fmt"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"

	"guestgate/frontend"
	"guestgate/internal/desktop"
)

// Keep the public Wails binding at window.go.main.App.
type App struct{ *desktop.App }

func main() {
	if !platformLaunch() {
		return
	}
	ui, shutdown := desktop.NewApp()
	app := &App{ui}
	o := &options.App{
		Title:       "GuestGate",
		DragAndDrop: &options.DragAndDrop{EnableFileDrop: true},
		AssetServer: &assetserver.Options{Assets: frontend.Assets}, Bind: []interface{}{app},
		OnStartup:     func(ctx context.Context) { desktop.AttachWindow(ui, ctx) },
		OnBeforeClose: func(ctx context.Context) bool { return desktop.BeforeClose(ctx, ui) },
		OnShutdown:    func(context.Context) { shutdown() },
	}
	platformWindow(o)
	err := wails.Run(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
