package portmap

import (
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/threatexpert/flowrelay"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

func TestParseRules(t *testing.T) {
	for _, bad := range []string{"TCP 1:0", "UDP 65536:9", "TCP 10:11\ntcp 10:12", "TCP 127.0.0.1:2:3\nTCP 2:4", "TCP 0.0.0.0:2:3\nTCP 127.0.0.1:2:4", "TCP 192.0.2.1:2:3\nTCP 0.0.0.0:2:5", "TCP :2:3", "TCP 224.1.2.3:2:3", "TCP 1:2:3", "HTTP 1:2"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	m, err := Parse(" tcp 13389:3389\r\n\nUDP 0.0.0.0:13389:3389\nTCP 192.0.2.1:13389:445 ")
	if err != nil || len(m.rules) != 3 {
		t.Fatal(m, err)
	}
	for i, want := range []string{"127.0.0.1:13389", "0.0.0.0:13389", "192.0.2.1:13389"} {
		if got := m.rules[i].listen.String(); got != want {
			t.Fatalf("listen = %s, want %s", got, want)
		}
	}
}

func TestConfiguredListenAddressReachesSocket(t *testing.T) {
	m, err := Parse("UDP 0.0.0.0:12345:3389")
	if err != nil {
		t.Fatal(err)
	}
	// Ask the OS for an available port while retaining the parsed address.
	m.rules[0].listen = netip.AddrPortFrom(m.rules[0].listen.Addr(), 0)
	session, err := flowrelay.Start(t.Context(), flowrelay.Config{Link: channel.New(16, 1500, ""), Outbound: unusedOutbound{}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := m.Bind(t.Context(), session, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")); err != nil {
		t.Fatal(err)
	}
	if addr := m.active[m.rules[0]].Addr().(*net.UDPAddr); !addr.IP.IsUnspecified() || addr.Port == 0 {
		t.Fatalf("unexpected listener: %v", addr)
	}
}

func TestBindingConflictReleasesEarlierPorts(t *testing.T) {
	reserve := func() *net.TCPListener {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	free, occupied := reserve(), reserve()
	defer occupied.Close()
	host := free.Addr().(*net.TCPAddr)
	free.Close()
	m, err := Parse(fmt.Sprintf("TCP %d:3389\nTCP %d:445", host.Port, occupied.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	session, err := flowrelay.Start(t.Context(), flowrelay.Config{Link: channel.New(16, 1500, ""), Outbound: unusedOutbound{}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err = m.Bind(t.Context(), session, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")); err == nil {
		t.Fatal("accepted occupied port")
	}
	again, err := net.ListenTCP("tcp4", host)
	if err != nil {
		t.Fatal("leaked earlier binding", err)
	}
	again.Close()
}

type unusedOutbound struct{ flowrelay.Outbound }

func TestLiveRulesKeepUnchangedListenersAndRejectConflicts(t *testing.T) {
	reserve := func() net.Listener {
		t.Helper()
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	first, second, occupied := reserve(), reserve(), reserve()
	defer occupied.Close()
	address := first.Addr().String()
	other := second.Addr().String()
	first.Close()
	second.Close()

	m, _ := Parse("")
	session, err := flowrelay.Start(t.Context(), flowrelay.Config{Link: channel.New(16, 1500, ""), Outbound: unusedOutbound{}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	update := func(raw string) error {
		return m.Update(t.Context(), raw, session, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"))
	}
	original := "TCP " + address + ":3389"
	if err := update(original); err != nil {
		t.Fatal(err)
	}
	key := m.rules[0]
	handle := m.active[key]
	extra := "TCP " + other + ":445"
	conflict := "TCP " + occupied.Addr().String() + ":445"
	if err := update("TCP " + address + ":80\n" + extra + "\n" + conflict); err == nil {
		t.Fatal("accepted occupied listener")
	}
	if len(m.active) != 1 || m.active[key] != handle {
		t.Fatal("failed update disrupted original listener")
	}
	if err := update(original + "\n" + extra); err != nil {
		t.Fatal(err)
	}
	if m.active[key] != handle {
		t.Fatal("unrelated addition restarted existing listener")
	}
	if err := update(original); err != nil {
		t.Fatal(err)
	}
	if m.active[key] != handle {
		t.Fatal("unrelated removal restarted existing listener")
	}
	released, err := net.Listen("tcp4", other)
	if err != nil {
		t.Fatal(err)
	}
	released.Close()
	if err := update(""); err != nil {
		t.Fatal(err)
	}
	released, err = net.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	released.Close()
}
