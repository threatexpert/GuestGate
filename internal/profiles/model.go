package profiles

type Preferences struct {
	Proxy, DNS, RESTPassword string
	AllowHostAccess          bool
	SkipExitConfirmation     bool
	RecordTraffic            bool
	RecordingRoot            string
}
