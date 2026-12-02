package filebridge

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestFrameBoundsAndTruncation(t *testing.T) {
	for _, input := range []string{"@0 {}\n", "@+1 {}\nx", "@01 {}\nx", "@524289 {}\n", "@1x {}\nx", "@1{}\nx", strings.Repeat("a", 49) + "\n", strings.Repeat("b", 70)} {
		_, _, err := ReadFrame(bufio.NewReaderSize(strings.NewReader(input), 16), 48)
		if err == nil {
			t.Fatalf("accepted invalid frame with %d bytes", len(input))
		}
	}
	for _, input := range []string{"{", "@2 {}\n", "@2 {}\nx"} {
		_, _, err := ReadFrame(bufio.NewReader(strings.NewReader(input)), 48)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal("truncated IPC frame", err)
		}
	}
	_, _, err := ReadFrame(bufio.NewReader(strings.NewReader("")), 48)
	if err != io.EOF {
		t.Fatal("expected clean end of pipe", err)
	}
}
