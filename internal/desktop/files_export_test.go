//go:build windows || darwin

package desktop

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestExportActivatesOnlyAfterPublishingScript(t *testing.T) {
	endpoint := netip.MustParseAddrPort("192.0.2.3:54321")
	target := filepath.Join(t.TempDir(), "client.py")
	var activations int
	activationErr := errors.New("invitation closed")
	activate := func(digest []byte) error {
		activations++
		body, err := os.ReadFile(target)
		if err != nil {
			t.Fatal("activation started before destination was published", err)
		}
		token := regexp.MustCompile(`DEFAULT_TOKEN\s*=\s*'([a-zA-Z0-9_-]+)'`).FindSubmatch(body)
		if len(token) != 2 {
			t.Fatal("saved script is missing its credential")
		}
		expected := sha256.Sum256(token[1])
		if !bytes.Equal(expected[:], digest) {
			t.Fatal("activation used a different credential from the published file")
		}
		return activationErr
	}
	if err := saveFileClient(t.Context(), target, "python", endpoint, activate); !errors.Is(err, activationErr) {
		t.Fatal("activation failure was not reported", err)
	}
	saved, err := os.ReadFile(target)
	if err != nil {
		t.Fatal("published file removed after activation failed", err)
	}
	if err := saveFileClient(t.Context(), target, "python", endpoint, activate); err == nil || activations != 1 {
		t.Fatal("unsuccessful save tried to change the active credential", err, activations)
	}
	if body, err := os.ReadFile(target); err != nil || !bytes.Equal(saved, body) {
		t.Fatal("existing destination changed", err)
	}
}
