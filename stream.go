package redact

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"sync"

	"github.com/skyhook-io/redact/internal/engine"
)

// NewReader returns a reader that redacts text from src. It buffers incomplete
// lines and may hold a Kubernetes manifest until its kind is known (up to 2 MiB
// plus a line). On a read error other than EOF it discards unfinished input.
// The caller owns src.
func NewReader(src io.Reader) io.Reader {
	return new(Redactor).NewReader(src)
}

// NewReader is like NewReader with the configured rules.
func (r *Redactor) NewReader(src io.Reader) io.Reader {
	return &reader{src: bufio.NewReader(src), stream: engine.Stream{Rules: r.rules}}
}

type reader struct {
	src    *bufio.Reader
	stream engine.Stream
	ready  string
	err    error
}

func (r *reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for r.ready == "" {
		if r.err != nil {
			return 0, r.err
		}
		line, err := r.src.ReadString('\n')
		r.err = err
		if err != nil && err != io.EOF {
			return 0, err
		}
		r.ready = r.stream.Text(r.stream.Next(line))
		if err == io.EOF {
			r.ready += r.stream.Text(r.stream.Rest())
		}
	}
	n := copy(p, r.ready)
	r.ready = r.ready[n:]
	return n, nil
}

// NewWriter returns a writer that redacts text before writing it to dst.
// Like NewReader it buffers incomplete lines and sometimes a Kubernetes
// manifest. Close writes the remaining text without closing dst.
// Concurrent calls are serialized. A single Write may produce several writes
// to dst, one per line. Use one writer per logical stream.
// After a write error, subsequent writes and Close return that error.
func NewWriter(dst io.Writer) io.WriteCloser {
	return new(Redactor).NewWriter(dst)
}

// NewWriter is like NewWriter with the configured rules.
func (r *Redactor) NewWriter(dst io.Writer) io.WriteCloser {
	return &writer{dst: dst, stream: engine.Stream{Rules: r.rules}}
}

type writer struct {
	mu      sync.Mutex
	dst     io.Writer
	stream  engine.Stream
	partial strings.Builder
	err     error
}

func (w *writer) emit(lines string) error {
	if lines == "" {
		return nil
	}
	out := w.stream.Text(lines)
	if out == "" {
		return nil
	}
	n, err := io.WriteString(w.dst, out)
	if err == nil && n != len(out) {
		err = io.ErrShortWrite
	}
	w.err = err
	return err
}

func (w *writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return 0, w.err
	}
	if w.dst == nil {
		return 0, io.ErrClosedPipe
	}
	n := 0
	for len(p) != 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			w.partial.Write(p)
			return n + len(p), nil
		}
		var line string
		if w.partial.Len() == 0 {
			line = string(p[:i+1])
		} else {
			w.partial.Write(p[:i+1])
			line = w.partial.String()
			w.partial.Reset()
		}
		if err := w.emit(w.stream.Next(line)); err != nil {
			return n, err
		}
		p = p[i+1:]
		n += i + 1
	}
	return n, nil
}

func (w *writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.dst == nil || w.err != nil {
		return w.err
	}
	if w.partial.Len() > 0 {
		line := w.partial.String()
		w.partial.Reset()
		if err := w.emit(w.stream.Next(line)); err != nil {
			return err
		}
	}
	err := w.emit(w.stream.Rest())
	w.dst = nil
	return err
}
