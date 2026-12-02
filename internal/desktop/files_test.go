//go:build windows || darwin

package desktop

import (
	"context"
	"errors"
	"guestgate/internal/filemanager"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestGuestFilenameSuggestion(t *testing.T) {
	for _, s := range []string{"", ".", "..", "../test", `..\test`, `C:\test`, "/tmp/test", "f:stream", "NUL.txt", "COM¹.log", "CON .txt", "bad.", "bad ", "hidden\u202egnp.exe", "a\nb"} {
		if safeHostName(s) {
			t.Errorf("accepted %q", s)
		}
	}
	for _, s := range []string{"报告 1.txt", ".gitignore", "résumé.pdf"} {
		if !safeHostName(s) {
			t.Errorf("rejected %q", s)
		}
	}
}

func TestDownloadPublishesOnlyToNewDestination(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "document.txt")
	write := func(f *os.File) error { _, err := f.WriteString("download"); return err }
	err := writeNewFile(t.Context(), target, func(f *os.File) error {
		if err := os.WriteFile(target, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
		return write(f)
	})
	if err == nil {
		t.Fatal("overwrote destination created during transfer")
	}
	if contents, err := os.ReadFile(target); err != nil || string(contents) != "original" {
		t.Fatal(string(contents), err)
	}
	if err := writeNewFile(t.Context(), target, func(*os.File) error { t.Fatal("wrote to pre-existing file"); return nil }); err == nil {
		t.Fatal("existing destination accepted")
	}

	next := filepath.Join(dir, "second.txt")
	ctx, cancel := context.WithCancel(t.Context())
	if err := writeNewFile(ctx, next, func(f *os.File) error { cancel(); return write(f) }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if contents, err := os.ReadDir(dir); err != nil || len(contents) != 1 {
		t.Fatal("partial download left behind", contents, err)
	}
	if err := writeNewFile(t.Context(), next, write); err != nil {
		t.Fatal(err)
	}
	if contents, err := os.ReadFile(next); err != nil || string(contents) != "download" {
		t.Fatal(string(contents), err)
	}
}

func TestDownloadRejectsChangedSizeAndTruncatedReply(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int64
		ops  []string
	}{
		{"changed size", 5, []string{"readOpen", "abort"}},
		{"truncated stream", 4, []string{"readOpen", "read", "abort"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ops []string
			req := func(ctx context.Context, r filemanager.Request) (filemanager.Response, error) {
				ops = append(ops, r.Op)
				if r.Op == "readOpen" {
					return filemanager.Response{Size: tc.size}, nil
				}
				return filemanager.Response{EOF: true}, nil
			}
			dir := t.TempDir()
			err := writeNewFile(t.Context(), filepath.Join(dir, "received.txt"), func(f *os.File) error {
				return transferFile(t.Context(), "from-guest.txt", 4, nil, f, req, func(int64, float64) {})
			})
			if err == nil || !slices.Equal(ops, tc.ops) {
				t.Fatal(err, ops)
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 0 {
				t.Fatal("unexpected host file", files, err)
			}
		})
	}
}

func TestUploadSendsRawChunksAtRequestedOffsets(t *testing.T) {
	src, err := os.CreateTemp(t.TempDir(), "upload")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	const total = filemanager.ChunkSize + 123
	if err := src.Truncate(total); err != nil {
		t.Fatal(err)
	}
	var n int
	request := func(_ context.Context, r filemanager.Request) (filemanager.Response, error) {
		switch r.Op {
		case "writeOpen":
		case "write":
			if r.Offset != int64(n) || len(r.Data) != min(filemanager.ChunkSize, total-n) {
				t.Fatalf("offset %d, size %d", r.Offset, len(r.Data))
			}
			n += len(r.Data)
		case "finish":
			if n != total {
				t.Fatal("missing bytes", n)
			}
		default:
			t.Fatalf("unexpected operation %s", r.Op)
		}
		return filemanager.Response{}, nil
	}
	if err := transferFile(t.Context(), "upload", total, src, nil, request, func(int64, float64) {}); err != nil {
		t.Fatal(err)
	}
}
