package guestclients

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestRenderScriptDefaults(t *testing.T) {
	endpoint := netip.MustParseAddrPort("192.0.2.50:52345")
	token := "test123456_credential-123"
	for _, kind := range []string{"python", "powershell"} {
		body, _, err := Script(kind, endpoint, token)
		if err != nil {
			t.Fatal(err)
		}
		literals := []string{"DEFAULT_GATEWAY = '192.0.2.50'", "DEFAULT_PORT = 52345", "DEFAULT_TOKEN = '" + token + "'"}
		if kind == "powershell" {
			literals = []string{"$defaultGateway = '192.0.2.50';", "$defaultPort = 52345;", "$defaultToken = '" + token + "';"}
			if strings.ContainsAny(string(body), "\r\n") {
				t.Fatal("PowerShell attachment contains a line break")
			}
		}
		for _, literal := range literals {
			if strings.Count(string(body), literal) != 1 {
				t.Fatalf("%s script is missing a session default", kind)
			}
		}
	}
	for _, bad := range []string{"", "short", token + "'bad", token + "\n"} {
		if _, _, err := Script("python", endpoint, bad); err == nil {
			t.Error("unsafe token accepted")
		}
	}
}

// Normalise checkout line endings so the same generated file works on both hosts.
func TestPowerShellTemplateMatchesSource(t *testing.T) {
	source, err := os.ReadFile("guestgate-files.ps1")
	if err != nil {
		t.Fatal(err)
	}
	normalized := strings.ReplaceAll(string(source), "\r\n", "\n")
	if fmt.Sprintf("%x", sha256.Sum256([]byte(normalized))) != powershellSourceHash {
		t.Fatal("guestgate-files.ps1 changed; run go generate ./frontend/guest-clients")
	}
}
