package settings

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestPersistAndValidateSettings(t *testing.T) {
	root := t.TempDir()
	for _, key := range []string{"APPDATA", "HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(key, root)
	}
	want := Defaults()
	got, err := Load()
	if err != nil || !reflect.DeepEqual(want, got) {
		t.Fatal(got, err)
	}
	path, err := Path()
	if err != nil || filepath.Base(filepath.Dir(path)) != "GuestGate" {
		t.Fatal(path, err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("reading defaults wrote to disk")
	}
	want.DNS = "1.1.1.1"
	want.Language = "en"
	want.CNSites = []string{"https://custom.example.cn/ip"}
	want.OtherSites = []string{"https://custom.example/ip"}
	want.LANAddress = "192.168.7.1"
	want.BatchSize, want.BatchDelay, want.QueryTimeout, want.LocalTimeout = 1, 4, 9, 2
	if err = Save(want); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Settings){
		func(s *Settings) { s.Language = "invalid" },
		func(s *Settings) { s.DNS = "bad" }, func(s *Settings) { s.CNSites = nil },
		func(s *Settings) { s.OtherSites = []string{"https://example.cn"} },
		func(s *Settings) { s.CNSites = []string{"http://example.cn"} },
		func(s *Settings) { s.BatchSize = 0 }, func(s *Settings) { s.QueryTimeout = 0 },
		func(s *Settings) { s.LocalTimeout = 4 }, func(s *Settings) { s.LANAddress = "8.8.8.8" },
	} {
		bad := want
		change(&bad)
		if Save(bad) == nil {
			t.Fatal("accepted invalid configuration", bad)
		}
	}
	got, err = Load()
	if err != nil || !reflect.DeepEqual(want, got) {
		t.Fatal(got, err)
	}
	if err = os.WriteFile(path, []byte(`{"dns":"1.1.1.1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = Load()
	if err != nil || got.QueryTimeout != Defaults().QueryTimeout || got.DNS != want.DNS || got.Language != "system" {
		t.Fatal(got, err)
	}
	for _, tc := range []struct {
		body  string
		sites []string
	}{
		{`{"otherSites":["https://api.myip.com/","https://custom.example/ip"]}`, []string{"https://custom.example/ip"}},
		{`{"otherSites":["https://api.myip.com/"]}`, Defaults().OtherSites},
	} {
		if err = os.WriteFile(path, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		got, err = Load()
		if err != nil || !reflect.DeepEqual(got.OtherSites, tc.sites) {
			t.Fatal(got, err)
		}
	}
	for _, tc := range []struct {
		body  string
		sites []string
	}{
		{`{"cnSites":["https://ip9.com.cn/get","https://ip.ustc.edu.cn/myip.php"]}`, Defaults().CNSites},
		{`{"siteListVersion":1,"cnSites":["https://custom.example.cn/ip","https://ip9.com.cn/get","https://whois.pconline.com.cn/ipJson.jsp?json=true"]}`, []string{"https://custom.example.cn/ip", pacificIP}},
		{`{"siteListVersion":1,"cnSites":["https://custom.example.cn/ip"]}`, []string{"https://custom.example.cn/ip"}},
		{`{"siteListVersion":2,"cnSites":["https://ip9.com.cn/get"]}`, []string{"https://ip9.com.cn/get"}},
	} {
		if err = os.WriteFile(path, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		got, err = Load()
		if err != nil || !reflect.DeepEqual(got.CNSites, tc.sites) {
			t.Fatal(got, err)
		}
	}
	if err = os.WriteFile(path, []byte("null"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(); err == nil {
		t.Fatal("invalid settings should report an error")
	}
	if err = Save(Defaults()); err != nil {
		t.Fatal(err)
	}
}
