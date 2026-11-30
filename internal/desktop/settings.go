package desktop

import (
	"strings"

	"guestgate/internal/settings"
)

func desktopDNS(raw string) (string, error) {
	if dns := strings.TrimSpace(raw); dns != "" {
		return dns, nil
	}
	s, err := settings.Load()
	return s.DNS, err
}

type SettingsView struct {
	SystemLanguage string
	Values         settings.Settings
	Defaults       settings.Settings
	Path           string
	LANAddresses   []LANOption
	LoadError      string
}

type LANOption struct{ Address, Interface string }

func (*App) GlobalSettings() SettingsView {
	d := settings.Defaults()
	path, _ := settings.Path()
	v := SettingsView{Defaults: d, Values: d, Path: path, SystemLanguage: systemLanguage()}
	if current, err := settings.Load(); err != nil {
		v.LoadError = err.Error()
	} else {
		v.Values = current
	}
	for _, a := range localLANAddresses() {
		v.LANAddresses = append(v.LANAddresses, LANOption{a.ip.String(), a.iface})
	}
	return v
}

func (*App) SaveGlobalSettings(s settings.Settings) error { return settings.Save(s) }
