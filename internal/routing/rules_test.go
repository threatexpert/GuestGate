package routing

import (
	"fmt"
	"strings"
	"testing"
)

func TestRuleMatching(t *testing.T) {
	r, err := Parse("# shared rules\r\ndirect *.Example.ORG.:*\r\nBLOCK api.example.org:443 # TLS\nDIRECT api.example.org:443\nBLOCK 192.0.2.1:*\nDIRECT [2001:db8::1]:80")
	if err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]Action{
		"api.example.org:443": Block, "api.example.org:80": Proxy,
		"sub.api.example.org:443": Proxy, "example.org:443": Proxy,
		"otherexample.org:80": Proxy, "192.0.2.1:53": Block,
		"[::ffff:192.0.2.1]:123": Block, "[2001:db8::1]:80": Direct, "[2001:db8::1]:443": Proxy,
	} {
		if got := r.Target(target, false); got != want {
			t.Errorf("%s: got %v, want %v", target, got, want)
		}
	}
	if !r.HasDirectDomain("api.example.org") || !r.HasDirectDomain("sub.api.example.org") || r.HasDirectDomain("example.org") {
		t.Fatal("incorrect wildcard host resolver selection")
	}
	for _, rule := range []string{"BLOCK", "DROP example.org", "DIRECT 1.2.3.999", "BLOCK foo:65536", "BLOCK example:0", "DIRECT https://example.org", "BLOCK a..b", "BLOCK [example.org]:53"} {
		if _, err := Parse("# comment\n" + rule); err == nil || !strings.Contains(err.Error(), "2") {
			t.Errorf("invalid rule %q: %v", rule, err)
		}
	}
}

func TestGroupedRulesRoundTrip(t *testing.T) {
	legacy := "BLOCK *.you.com:* # subdomains\r\nDIRECT 192.0.2.7:443\r\nBLOCK [2001:db8::1]:80"
	want := Lists{Block: "*.you.com:* # subdomains\n[2001:db8::1]:80", Direct: "192.0.2.7:443"}
	lists, err := ReadLists(legacy)
	if err != nil || lists != want {
		t.Fatal(lists, err)
	}
	raw, err := lists.Text()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadLists("\uFEFF" + strings.ReplaceAll(raw, "\n", "\r\n"))
	if err != nil || got != want {
		t.Fatal(got, err)
	}
	r, err := Parse(raw)
	if err != nil || !r.BlocksDomain("a.you.com") || r.BlocksDomain("you.com") || r.Target("192.0.2.7:443", false) != Direct {
		t.Fatal(r, err)
	}
	for _, value := range []string{"[direct]", "a.example:0", "DIRECT b.example"} {
		if _, err := (Lists{Block: "a.example:*\n" + value}).Text(); err == nil || !strings.Contains(err.Error(), "2") {
			t.Fatal(value, err)
		}
	}
	if _, err := ReadLists("[block]\n*.you.com:*\n[typo]\nfoo.com"); err == nil {
		t.Fatal("accepted malformed import")
	}
}

func TestNetworkAndPortRules(t *testing.T) {
	lists := Lists{
		Block:  "172.16.0.0/16:8000\n[2001:db8:1::/48]:443\n*.test.example:*\n*:9000",
		Direct: "172.16.42.1:*\n[::ffff:192.0.2.0/120]:*\n2001:db8::/32:8000\n*.test.example:443\n[::1]:9000",
	}
	raw, err := lists.Text()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ReadLists(raw); err != nil || got != lists {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	r, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]Action{
		"172.16.0.0:8000": Block, "172.16.255.255:8000": Block, "172.17.0.0:8000": Proxy,
		"172.16.42.1:8000": Block, "172.16.42.1:8001": Direct, "172.16.42.2:8001": Proxy,
		"[::ffff:172.16.0.5]:8000": Block, "192.0.2.255:80": Direct, "192.0.3.0:80": Proxy,
		"[2001:db8:1::1]:443": Block, "[2001:db8:1::1]:8000": Direct, "[2001:db8:2::1]:443": Proxy,
		"test.example:443": Proxy, "a.test.example:443": Block, "a.test.example:123": Block,
		"any.example:9000": Block, "203.0.113.9:9000": Block, "[::1]:9000": Block,
	} {
		if got := r.Target(target, false); got != want {
			t.Errorf("%s: got %v, want %v", target, got, want)
		}
	}
	if !r.BlocksDomain("a.test.example") || r.BlocksDomain("any.example") {
		t.Fatal("incorrect whole-domain block")
	}
	for _, rule := range []string{"172.16.*.*:8000", "172.16.*:8000", "*.16.0.0", "2001:db8:*:8000", "172.16.0.0/33:8000", "172.16.0.0/16:", "172.16.0.0/16:0", "172.16.0.0/16:65536", "[2001:db8::/129]:*"} {
		if _, err := (Lists{Block: rule}).Text(); err == nil {
			t.Errorf("editor accepted %q", rule)
		}
		if _, err := Parse("[block]\n" + rule); err == nil {
			t.Errorf("import accepted %q", rule)
		}
	}
}

func TestAnyHostAndOverlappingNetworks(t *testing.T) {
	r, err := Parse("[direct]\n*:8000\n[block]\n10.0.0.0/8:*\n[direct]\n10.1.0.0/16:*")
	if err != nil {
		t.Fatal(err)
	}
	if r.HasDomains() || r.MatchesBlockedName("example.org") {
		t.Fatal("port and network rules should not synthesize DNS answers")
	}
	for _, host := range []string{"example.org", "172.16.1.1", "[2001:db8::1]"} {
		if r.Target(host+":8000", false) != Direct || r.Target(host+":8001", false) != Proxy {
			t.Fatal(host)
		}
	}
	if r.Target("10.1.2.3:80", false) != Block || r.Target("10.1.2.3:8000", false) != Block {
		t.Fatal("overlapping network block lost")
	}
	for _, tc := range []struct {
		rule         string
		v4, v6, name Action
	}{
		{"0.0.0.0/0:*", Block, Proxy, Proxy}, {"[::/0]:*", Proxy, Block, Proxy}, {"*:*", Block, Block, Block},
	} {
		r, err := Parse("BLOCK " + tc.rule)
		if err != nil || r.Target("192.0.2.1:123", false) != tc.v4 || r.Target("[::1]:80", false) != tc.v6 || r.Target("example.org:443", false) != tc.name {
			t.Fatal(tc, err)
		}
	}
}

func BenchmarkTarget(b *testing.B) {
	var raw strings.Builder
	raw.WriteString("[direct]\n*.example.org:*\n172.16.0.0/16:8000\n[block]\n")
	for i := 0; i < 1200; i++ {
		fmt.Fprintf(&raw, "server%d.example:*\n", i)
	}
	r, err := Parse(raw.String())
	if err != nil {
		b.Fatal(err)
	}
	for _, target := range []string{"cdn.example.org:443", "server913.example:4000", "172.16.4.7:8000"} {
		b.Run(target, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				r.Target(target, true)
			}
		})
	}
}

func TestPortRequired(t *testing.T) {
	for _, addr := range []string{"*", "example.org", "*.example.org", "192.0.2.2", "172.16.0.0/16", "::1", "2001:db8::/32", "[::1]", "example.org:"} {
		if _, err := (Lists{Direct: "ok.example:80\n# note\n" + addr}).Text(); err == nil || !strings.Contains(err.Error(), "宿主机直连列表第 3 行缺少端口") || !strings.Contains(err.Error(), ":*") {
			t.Errorf("%q editor: %v", addr, err)
		}
		for _, raw := range []string{"[block]\n" + addr, "DIRECT " + addr} {
			if _, err := Parse(raw); err == nil {
				t.Error("accepted", raw)
			}
			if _, err := ReadLists(raw); err == nil {
				t.Error("imported", raw)
			}
		}
	}
	for _, addr := range []string{"example.org:0", "*:65536", "192.0.2.0/24:abc", "[::1]:-1", "foo:**"} {
		if _, err := (Lists{Block: addr}).Text(); err == nil || !strings.Contains(err.Error(), "阻断列表第 1 行的端口无效") {
			t.Errorf("%q: %v", addr, err)
		}
	}
	if !ValidHost("guestgate.test") {
		t.Fatal("proxy host validation requires a rule port")
	}
}

func TestUpgradeSavedRules(t *testing.T) {
	raw := "\uFEFFBLOCK *.you.com # subdomains\r\nDIRECT 2001:db8::\r\n[block]\n*\n203.0.113.8\n[direct]\n  172.16.0.0/16  # site\n2001:db8::/32\nexample.org:443\n"
	want := "\uFEFFBLOCK *.you.com:* # subdomains\r\nDIRECT [2001:db8::]:*\r\n[block]\n*:*\n203.0.113.8:*\n[direct]\n  172.16.0.0/16:*  # site\n[2001:db8::/32]:*\nexample.org:443\n"
	if got := UpgradeSavedRules(raw); got != want || UpgradeSavedRules(got) != want {
		t.Fatal(got)
	}
	if _, err := Parse(want); err != nil {
		t.Fatal(err)
	}
	invalid := "[block]\nexample.org:\ninvalid..host\nfoo:0\n"
	if got := UpgradeSavedRules(invalid); got != invalid {
		t.Fatal(got)
	}
}
