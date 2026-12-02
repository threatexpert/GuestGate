package profiles

type Preferences struct {
	PortMappings             string
	Proxy, DNS, RESTPassword string
	FakeIP                   bool
	AllowHostAccess          bool
	SkipExitConfirmation     bool
	RecordTraffic            bool
	RecordingRoot            string
}
