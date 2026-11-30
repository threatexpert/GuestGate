package elevation

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Exercise the actual Windows handle transfer across processes without touching
// VMware or asking for consent on unattended build runners.
func TestCallerPipeRoundTrip(t *testing.T) {
	if args := os.Getenv("GUESTGATE_TEST_PIPE"); args != "" {
		p, caller, err := openCallerPipes(strings.Fields(args))
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(caller)
		defer p.Close()
		var request [5]byte
		if _, err = io.ReadFull(p, request[:]); err != nil || string(request[:]) != "hello" {
			t.Fatal(request, err)
		}
		if _, err = io.WriteString(p, "world"); err != nil {
			t.Fatal(err)
		}
		return
	}
	input, send, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	defer send.Close()
	receive, output, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer receive.Close()
	defer output.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestCallerPipeRoundTrip$")
	cmd.Env = append(os.Environ(), fmt.Sprintf("GUESTGATE_TEST_PIPE=%d %d %d", os.Getpid(), input.Fd(), output.Fd()))
	var log bytes.Buffer
	cmd.Stdout = &log
	cmd.Stderr = &log
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(send, "hello"); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- cmd.Wait() }()
	select {
	case err = <-finished:
		if err != nil {
			t.Fatalf("%s: %v", log.String(), err)
		}
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		<-finished
		t.Fatal("child timed out")
	}
	output.Close()
	got, err := io.ReadAll(receive)
	if err != nil || string(got) != "\x01world" {
		t.Fatal(got, err)
	}
}

func TestAdminPipeHandoffRestoresCallerACL(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("ordinary desktop token required")
	}
	read := func() string {
		sd, err := windows.GetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return sd.String()
	}
	before := read()
	restore, err := allowAdminHandoff()
	if err != nil {
		t.Fatal(err)
	}
	during := read()
	if err = restore(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(during, ";;;BA)") || before != read() {
		t.Fatal("temporary administrator access was not restored")
	}
}
