package main

import (
	"github.com/wailsapp/wails/v2/pkg/options"
)

func platformLaunch() bool { return true }
func platformWindow(o *options.App) {
	o.Width, o.Height = 960, 720
}
