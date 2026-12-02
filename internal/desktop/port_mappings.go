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
	if id == "" {
		return a.SavePreferences(vm, prefs)
	}
	previous, err := a.LoadPreferences(vm)
	if err != nil {
		return err
	}
	if err := a.updatePortMappings(vm, id, prefs.PortMappings); err != nil {
		return err
	}
	if err := a.SavePreferences(vm, prefs); err != nil {
		var old string
		if previous != nil {
			old = previous.PortMappings
		}
		if restore := a.updatePortMappings(vm, id, old); restore != nil {
			return fmt.Errorf("%w · 恢复原端口映射失败：%w", err, restore)
		}
		return err
	}
	return nil
}
