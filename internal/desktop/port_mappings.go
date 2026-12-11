//go:build windows || darwin

package desktop

import (
	"fmt"

	"guestgate/internal/portmap"
	"guestgate/internal/profiles"
)

// SavePortMappings is serialized with other profile writes by the VM editor.
func (a *App) SavePortMappings(vm, id string, prefs profiles.Preferences) error {
	if _, err := portmap.Parse(prefs.PortMappings); err != nil {
		return err
	}
	return a.saveLivePreferences(vm, id, prefs, func(p profiles.Preferences) error {
		return a.updatePortMappings(vm, id, p.PortMappings)
	})
}

func (a *App) SaveRoutingRules(vm, id string, prefs profiles.Preferences) error {
	if err := prefs.ValidateRoutes(); err != nil {
		return err
	}
	return a.saveLivePreferences(vm, id, prefs, func(p profiles.Preferences) error {
		return a.updateRoutingRules(vm, id, p.RouteRules)
	})
}

func (a *App) saveLivePreferences(vm, id string, prefs profiles.Preferences, apply func(profiles.Preferences) error) error {
	if id == "" {
		return a.SavePreferences(vm, prefs)
	}
	previous, err := a.LoadPreferences(vm)
	if err != nil {
		return err
	}
	if err := apply(prefs); err != nil {
		return err
	}
	if err := a.SavePreferences(vm, prefs); err != nil {
		if previous == nil {
			previous = &profiles.Preferences{}
		}
		if restore := apply(*previous); restore != nil {
			return fmt.Errorf("%w · 恢复原会话配置失败：%w", err, restore)
		}
		return err
	}
	return nil
}
