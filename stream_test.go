package redact_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/skyhook-io/redact"
	"github.com/skyhook-io/redact/internal/cases"
)

func TestStreams(t *testing.T) {
	all, err := cases.LoadText(os.DirFS("testdata"), "cases")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range all {
		if redact.Contains(c.Input) != (c.Input != c.Want) || redact.Contains(c.Want) {
			t.Fatalf("Contains disagrees with expected output for %s", c.ID)
		}
		got, err := io.ReadAll(redact.NewReader(iotest.OneByteReader(strings.NewReader(c.Input))))
		if err != nil || string(got) != c.Want {
			t.Fatalf("reader %s: %q, %v, want %q", c.ID, got, err, c.Want)
		}
		var dst bytes.Buffer
		w := redact.NewWriter(&dst)
		for i := 0; i < len(c.Input); i++ {
			if n, err := w.Write([]byte{c.Input[i]}); n != 1 || err != nil {
				t.Fatalf("%s: %d %v", c.ID, n, err)
			}
		}
		if err := w.Close(); err != nil || dst.String() != c.Want {
			t.Fatalf("writer %s: %q, %v, want %q", c.ID, dst.String(), err, c.Want)
		}
	}
}

func TestStreamBoundaries(t *testing.T) {
	var dst bytes.Buffer
	w := redact.NewWriter(&dst)
	chunk := "first\r\nsecond\npassword=hun"
	if n, err := io.WriteString(w, chunk); err != nil || n != len(chunk) || dst.String() != "first\r\nsecond\n" {
		t.Fatalf("%d %v %q", n, err, dst.String())
	}
	tail := "ter2\napiVersion: v1\ndata:\n  x: dGVzdA==\nkind: Secret"
	if _, err := io.WriteString(w, tail); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := w.Write([]byte("extra")); n != 0 || err != io.ErrClosedPipe {
		t.Fatalf("after close: %d %v", n, err)
	}
	if got, want := dst.String(), redact.Text(chunk+tail); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	input := strings.Repeat("z", 100<<10) + " password=sample123"
	r := redact.NewReader(strings.NewReader(input))
	if n, err := r.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty read: %d, %v", n, err)
	}
	if err := iotest.TestReader(r, []byte(redact.Text(input))); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentLogRecords(t *testing.T) {
	var dst bytes.Buffer
	w := redact.NewWriter(&dst)
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if _, err := io.WriteString(w, "password=hunter2\n"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if dst.String() != strings.Repeat("password=[REDACTED]\n", 100) {
		t.Fatal("concurrent records were lost or interleaved")
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestStreamErrors(t *testing.T) {
	src := io.MultiReader(strings.NewReader("ok\napiVersion: v1\ndata:\n  field: unfinished"), iotest.ErrReader(io.ErrUnexpectedEOF))
	got, err := io.ReadAll(redact.NewReader(src))
	if !errors.Is(err, io.ErrUnexpectedEOF) || string(got) != "ok\n" {
		t.Fatalf("%q %v", got, err)
	}
	w := redact.NewWriter(shortWriter{})
	if _, err := io.WriteString(w, "one\n"); err != io.ErrShortWrite {
		t.Fatalf("short write: %v", err)
	}
	if n, err := io.WriteString(w, "two"); n != 0 || err != io.ErrShortWrite {
		t.Fatalf("after error: %d %v", n, err)
	}
	if err := w.Close(); err != io.ErrShortWrite {
		t.Fatalf("close: %v", err)
	}
	w = redact.NewWriter(shortWriter{})
	if _, err := io.WriteString(w, "tail"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != io.ErrShortWrite {
		t.Fatalf("flush: %v", err)
	}
}
