package profiles

import (
	"guestgate/internal/routing"
	"guestgate/internal/traffic"
)

type Preferences struct {
	TrafficHidden            string
	RouteRules               string
	PortMappings             string
	Proxy, DNS, RESTPassword string
	FakeIP                   bool
	EnableIPv6               bool
	AllowHostAccess          bool
	SkipExitConfirmation     bool
	RecordTraffic            bool
	RecordingRoot            string
}

func (p Preferences) ValidateRoutes() error {
	if _, err := traffic.NormalizeHidden(p.TrafficHidden); err != nil {
		return err
	}
	_, err := routing.Parse(p.RouteRules)
	return err
}
