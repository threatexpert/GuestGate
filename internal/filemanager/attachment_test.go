package filemanager

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestScriptDefaultsMatchFileEndpoint(t *testing.T) {
	m := new(Manager)
	defer m.Close()
	for i, route := range []struct {
		suffix string
		path   string
	}{
		{"py", "/guestgate-files.py"},
		{"ps1", "/guestgate-files.ps1"},
		{"py", "/"},
		{"ps1", "/"},
	} {
		gateway := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		s, err := m.Open(gateway)
		if err != nil {
			t.Fatal(err)
		}
		endpoint := netip.MustParseAddrPort(s.Address)
		if s.DownloadAddress == s.PythonDownloadAddress || s.Address == s.DownloadAddress || s.Address == s.PythonDownloadAddress {
			t.Fatal("file session and attachment addresses must be distinct", s)
		}
		address := s.DownloadAddress
		if route.path == "/" && route.suffix == "py" {
			address = s.PythonDownloadAddress
		}
		c := dialTest(t, m, address)
		if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: guestgate\r\n\r\n", route.path); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK || int64(len(body)) != res.ContentLength || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("script .%s: status %d, length %d, error %v", route.suffix, res.StatusCode, len(body), err)
		}
		if got := res.Header.Get("Content-Disposition"); got != fmt.Sprintf(`attachment; filename="guestgate-files.%s"`, route.suffix) {
			t.Fatal(got)
		}
		gatewayName, portName := "DEFAULT_GATEWAY", "DEFAULT_PORT"
		if route.suffix == "ps1" {
			line := strings.TrimSuffix(strings.TrimSuffix(string(body), "\n"), "\r")
			if strings.ContainsAny(line, "\r\n") {
				t.Fatal("downloaded PowerShell attachment occupies multiple lines")
			}
			gatewayName, portName = "$defaultGateway", "$defaultPort"
		}
		for _, setting := range []struct{ name, value string }{
			{gatewayName, fmt.Sprintf("'%s'", gateway)},
			{portName, fmt.Sprint(endpoint.Port())},
		} {
			assignment := regexp.MustCompile(regexp.QuoteMeta(setting.name) + `\s*=\s*` + regexp.QuoteMeta(setting.value) + `(?:[;\s]|$)`)
			if !assignment.Match(body) {
				t.Fatalf("script .%s is missing the current value of %s", route.suffix, setting.name)
			}
		}
		m.Close()
	}
}

// The caller can already hold the token from the prefix of the response.
// Authorize it only after the entire GET succeeds, even if hello arrives first.
func TestGreetingDuringAttachment(t *testing.T) {
	for _, completed := range []bool{true, false} {
		t.Run(fmt.Sprintf("complete=%v", completed), func(t *testing.T) {
			m, state := offer(t)
			previous := issue(t, m)
			attachment := dialTest(t, m, state.PythonDownloadAddress)
			if _, err := fmt.Fprint(attachment, "GET / HTTP/1.1\r\nHost: gateway\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(attachment), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			prefix := make([]byte, 2048)
			if _, err = io.ReadFull(response.Body, prefix); err != nil {
				t.Fatal(err)
			}
			token := tokenFromScript(t, prefix)
			guest := dialTest(t, m, state.Address)
			if err = json.NewEncoder(guest).Encode(map[string]any{"op": "hello", "token": token}); err != nil {
				t.Fatal(err)
			}
			guest.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
			if _, err = guest.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("decided before HTTP write settled", err)
			}
			guest.SetReadDeadline(time.Now().Add(3 * time.Second))
			want := "denied"
			if completed {
				want = "ready"
				if _, err = io.Copy(io.Discard, response.Body); err != nil {
					t.Fatal(err)
				}
			} else {
				attachment.Close()
			}
			var result struct{ Op string }
			if err = json.NewDecoder(guest).Decode(&result); err != nil || result.Op != want {
				t.Fatal(result.Op, err)
			}
			if !completed {
				greet(t, dialTest(t, m, state.Address), previous, "ready")
			}
		})
	}
}
