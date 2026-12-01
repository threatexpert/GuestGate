package gateway

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestGuestDNSAtHostAddressUsesProxy(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsGlobalUnicast() {
			continue
		}
		proxy := dnsListener(t)
		g, _ := dnsStack(t, proxy, "", "")
		target := prefix.Addr()
		if target == g.ip {
			continue
		}
		q := guestDNSQuery(t, g, target.String(), 44000, 'x')
		answerTCPDNS(t, acceptDNSControl(t, proxy, 0), netip.AddrPortFrom(target, 53), q)
		expectGuestDNS(t, g, target.String(), 44000, q)
		return
	}
	t.Skip("no routable host IPv4 address")
}

func TestIsolatedAssignmentIdentity(t *testing.T) {
	a := `D:\VMs\a\Windows.vmx`
	if ownerID(a) != ownerID(strings.ToLower(a)) || ownerID(a) == ownerID(`D:\VMs\b\Windows.vmx`) {
		t.Fatal("ambiguous VM identity")
	}
	got := networkArray([]string{"VMnet19", "nat", "VMNet1", "VMnet2';throw"})
	if got != "@('vmnet19','vmnet1')" {
		t.Fatalf("invalid VMware network list: %s", got)
	}
}

func TestPowerShellErrorPreservesUnicode(t *testing.T) {
	const message = "无法创建网络配置项"
	_, err := powershell("throw '" + message + "'")
	if err == nil || !strings.Contains(err.Error(), message) {
		t.Fatalf("missing PowerShell diagnostic: %v", err)
	}
}
