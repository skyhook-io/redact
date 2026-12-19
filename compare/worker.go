package compare

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// worker is a tool in a process of its own, for tools that are not Go
// libraries. README.md describes the protocol.
type worker struct {
	version string
	cmd     *exec.Cmd
	mu      sync.Mutex // one text at a time
	in      io.Writer
	out     *bufio.Reader
	busy    atomic.Int64 // nanoseconds, as measured by the process itself
}

func startWorker(argv ...string) (*worker, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	w := &worker{cmd: cmd, in: in, out: bufio.NewReader(out)}
	var hello struct {
		Ready   bool
		Version string
	}
	if err = w.read(&hello); err != nil || !hello.Ready {
		w.kill()
		_ = cmd.Wait()
		lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
		return nil, fmt.Errorf("%s did not get ready (%v): %s", argv[0], err, lines[len(lines)-1])
	}
	w.version = hello.Version
	return w, nil
}

func (w *worker) text(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", errors.New("JSON cannot carry a text that is not UTF-8")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	enc := json.NewEncoder(w.in)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return "", fmt.Errorf("worker stopped: %w", err)
	}
	var answer struct {
		Out, Err string
		NS       int64
	}
	if err := w.read(&answer); err != nil {
		return "", fmt.Errorf("worker stopped: %w", err)
	}
	w.busy.Add(answer.NS)
	if answer.Err != "" {
		return "", errors.New(answer.Err)
	}
	return answer.Out, nil
}

func (w *worker) read(v any) error {
	line, err := w.out.ReadBytes('\n')
	if err != nil {
		return err
	}
	return json.Unmarshal(line, v)
}

func (w *worker) busyTime() time.Duration { return time.Duration(w.busy.Load()) }

func (w *worker) kill() { _ = w.cmd.Process.Kill() }
