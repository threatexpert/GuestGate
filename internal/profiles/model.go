package profiles

type Preferences struct {
	PortMappings             string
	Proxy, DNS, RESTPassword string
	FakeIP                   bool
	EnableIPv6               bool
	AllowHostAccess          bool
	SkipExitConfirmation     bool
	RecordTraffic            bool
	RecordingRoot            string
}
