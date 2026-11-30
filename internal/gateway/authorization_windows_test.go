package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/rpc"
	"testing"
	"time"
)

func TestAuthorizationCancellationPrecedesNetworkSetup(t *testing.T) {
	reader, input := io.Pipe()
	output, writer := io.Pipe()
	defer input.Close()
	defer output.Close()
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		err := serveManager(reader, writer, false, func() (*rpc.Client, error) {
			close(entered)
			<-release
			return nil, errors.New("用户已取消授权")
		})
		writer.Close()
		done <- err
	}()
	enc, dec := json.NewEncoder(input), json.NewDecoder(output)
	send := func(action, vm string) {
		t.Helper()
		if err := enc.Encode(WorkerCommand{Action: action, Config: Config{VM: vm}}); err != nil {
			t.Fatal(err)
		}
	}
	read := func() WorkerEvent {
		t.Helper()
		var e WorkerEvent
		if err := dec.Decode(&e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	send("start", "first")
	if e := read(); !e.State.Running || e.State.SessionID != "" {
		t.Fatal(e)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no authorization request")
	}
	send("start", "second")
	read() // A second VM shares the pending consent.
	send("stop", "first")
	if e := read(); e.State.Phase != "stopped" || e.VM != "first" {
		t.Fatal(e)
	}
	close(release)
	if e := read(); e.State.Phase != "error" || e.VM != "second" || e.State.SessionID != "" {
		t.Fatal(e)
	}
	input.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestClosingDuringAuthorizationDoesNotStartSession(t *testing.T) {
	reader, input := io.Pipe()
	output, writer := io.Pipe()
	release := make(chan struct{})
	defer close(release)
	done := make(chan error, 1)
	go func() {
		done <- serveManager(reader, writer, false, func() (*rpc.Client, error) { <-release; return nil, errors.New("cancel") })
		writer.Close()
	}()
	json.NewEncoder(input).Encode(WorkerCommand{Action: "start", Config: Config{VM: "fixture"}})
	var e WorkerEvent
	if err := json.NewDecoder(output).Decode(&e); err != nil {
		t.Fatal(err)
	}
	input.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("close waited on UAC")
	}
	output.Close()
}
