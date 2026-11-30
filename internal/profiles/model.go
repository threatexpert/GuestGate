package profiles

type Preferences struct {
	Proxy, DNS, RESTPassword string
	FakeIP                   bool
	AllowHostAccess          bool
	SkipExitConfirmation     bool
	RecordTraffic            bool
	RecordingRoot            string
}
