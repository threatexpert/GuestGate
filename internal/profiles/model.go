package profiles

import (
	"guestgate/internal/routing"
	"guestgate/internal/traffic"
)

type Preferences struct {
	TrafficHidden            string
	AppProxy                 routing.AppProxy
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
	if _, _, err := p.AppProxy.Endpoint(); err != nil {
		return err
	}
	if _, err := traffic.NormalizeHidden(p.TrafficHidden); err != nil {
		return err
	}
	_, err := routing.Parse(p.RouteRules)
	return err
}
