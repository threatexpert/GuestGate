package routing

import (
	"strings"
	"testing"
)

func TestRuleMatching(t *testing.T) {
	r, err := Parse("# shared rules\r\ndirect *.Example.ORG.\r\nBLOCK api.example.org:443 # TLS\nDIRECT api.example.org:443\nBLOCK 192.0.2.1\nDIRECT [2001:db8::1]:80")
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
	legacy := "BLOCK *.you.com # subdomains\r\nDIRECT 192.0.2.7:443\r\nBLOCK [2001:db8::1]:80"
	want := Lists{Block: "*.you.com # subdomains\n[2001:db8::1]:80", Direct: "192.0.2.7:443"}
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
		if _, err := (Lists{Block: "a.example\n" + value}).Text(); err == nil || !strings.Contains(err.Error(), "2") {
			t.Fatal(value, err)
		}
	}
	if _, err := ReadLists("[block]\n*.you.com\n[typo]\nfoo.com"); err == nil {
		t.Fatal("accepted malformed import")
	}
}

func TestNetworkAndPortRules(t *testing.T) {
	lists := Lists{
		Block:  "172.16.0.0/16:8000\n[2001:db8:1::/48]:443\n*.test.example:*\n*:9000",
		Direct: "172.16.42.1:*\n::ffff:192.0.2.0/120\n2001:db8::/32:8000\n*.test.example:443\n[::1]:9000",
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
	r, err := Parse("[direct]\n*:8000\n[block]\n10.0.0.0/8:*\n[direct]\n10.1.0.0/16")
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
		{"0.0.0.0/0:*", Block, Proxy, Proxy}, {"::/0", Proxy, Block, Proxy}, {"*:*", Block, Block, Block}, {"*", Block, Block, Block},
	} {
		r, err := Parse("BLOCK " + tc.rule)
		if err != nil || r.Target("192.0.2.1:123", false) != tc.v4 || r.Target("[::1]:80", false) != tc.v6 || r.Target("example.org:443", false) != tc.name {
			t.Fatal(tc, err)
		}
	}
}
