package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/skyhook-io/redact/internal/engine"
)

// filter is a redact process that the output of a command goes through.
//
// The command may leave a program in the background that keeps the pipe open, so
// the end of the pipe doesn't tell when the command's own output is out. Instead
// a mark goes into the pipe when the command has ended. The process takes it out
// and reports when it has written what came before it.
type filter struct {
	in   *os.File
	mark string
	done chan error // the process has ended

	// untilEnd says to wait for the end of the pipe, also if something in the
	// background holds it.
	untilEnd bool

	// Both are also closed when the process has ended.
	written chan struct{} // what came before the mark is out
	readAll chan struct{} // the pipe has ended
}

// markName is the variable that tells the process the mark. It then writes a
// byte to file 3 when it gets that far, and closes it at the end of its input.
const markName = "REDACT_END_OF_COMMAND"

const filterFlag = "--internal-filter"

func withoutMark() []string {
	env := os.Environ()
	kept := env[:0]
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		if !strings.EqualFold(key, markName) {
			kept = append(kept, kv)
		}
	}
	return kept
}

// The parent writes the config, optional ID key and secret values before
// handing this pipe to the shell. Both filters get the same snapshot.
// Only the config size and presence of optional sections are public.
func runFilter(size string) error {
	size, values := strings.CutPrefix(size, "values:")
	size, ids := strings.CutPrefix(size, "ids:")
	n, err := strconv.Atoi(size)
	if err != nil || n < 0 || n > maxConfigBytes {
		return errors.New("invalid filter configuration size")
	}
	var cfg configuration
	if n != 0 {
		raw := make([]byte, n)
		if _, err = io.ReadFull(os.Stdin, raw); err != nil {
			return err
		}
		if cfg, err = parseConfig(raw, false); err != nil {
			return err
		}
	}
	if ids {
		cfg.rules.IDs = new(engine.IDKey)
		if _, err := io.ReadFull(os.Stdin, cfg.rules.IDs[:]); err != nil {
			return err
		}
	}
	if values {
		var header [4]byte
		if _, err := io.ReadFull(os.Stdin, header[:]); err != nil {
			return err
		}
		n := binary.LittleEndian.Uint32(header[:])
		if n == 0 || n > engine.MaxSecretBytes+engine.MaxSecrets-1 {
			return errors.New("invalid filter secret payload size")
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(os.Stdin, data); err != nil {
			return err
		}
		cfg.rules, err = cfg.rules.WithSecrets(strings.Split(string(data), "\x00")...)
		if err != nil {
			return err
		}
	}
	var in io.Reader = os.Stdin
	if mark := os.Getenv(markName); mark != "" {
		in = &filterInput{in: in, mark: []byte("\x00" + mark + "\x00"), to: os.NewFile(3, "report")}
	}
	return cfg.runText(in, os.Stdout, modeRedact)
}

func startFilter(self string, to *os.File, cfg configuration) (*filter, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	f := &filter{in: w, done: make(chan error, 1), written: make(chan struct{}), readAll: make(chan struct{})}
	size := strconv.Itoa(len(cfg.raw))
	if cfg.rules.IDs != nil {
		size = "ids:" + size
	}
	if cfg.secretData != nil {
		size = "values:" + size
	}
	cmd := exec.Command(self, filterFlag, size)
	cmd.Env = withoutMark()
	cmd.Stdin, cmd.Stdout = r, to  // not standard error, which it would keep open
	cmd.SysProcAttr = ownSession() // outlives what stops the command
	if runtime.GOOS == "windows" { // where a process can't get file 3
		close(f.written)
		f.untilEnd = true
	} else {
		said, says, err := os.Pipe()
		if err != nil {
			r.Close()
			w.Close()
			return nil, err
		}
		defer says.Close()
		f.mark = "\x00" + rand.Text() + "\x00"
		cmd.ExtraFiles = []*os.File{says}
		cmd.Env = append(cmd.Env, markName+"="+f.mark[1:len(f.mark)-1])
		go func() {
			defer said.Close()
			_, _ = said.Read(make([]byte, 1))
			close(f.written)
			_, _ = said.Read(make([]byte, 1))
			close(f.readAll)
		}()
	}
	if err := cmd.Start(); err != nil {
		r.Close()
		w.Close()
		return nil, err
	}
	go func() { f.done <- cmd.Wait() }()
	r.Close() // a failed child must break the pipe even for a large configuration
	if len(cfg.raw) > 0 {
		if _, err := w.Write(cfg.raw); err != nil {
			w.Close()
			return nil, err
		}
	}
	if cfg.rules.IDs != nil {
		if _, err := w.Write(cfg.rules.IDs[:]); err != nil {
			w.Close()
			return nil, err
		}
	}
	if data := cfg.secretData; data != nil {
		if _, err := w.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(*data)))); err != nil {
			w.Close()
			return nil, err
		}
		if _, err := w.WriteString(*data); err != nil {
			w.Close()
			return nil, err
		}
	}
	return f, nil
}

// commandEnded is for when the command will write no more.
func (f *filter) commandEnded() {
	_, _ = f.in.WriteString(f.mark) // fails if nobody reads the output any more
	f.in.Close()
}

// wait returns when the process has ended, or when the time is up and something
// in the background still holds the pipe.
func (f *filter) wait(timeout context.Context) error {
	if f.untilEnd {
		return <-f.done
	}
	select {
	case <-f.readAll:
		return <-f.done
	case err := <-f.done:
		return err
	case <-timeout.Done():
		select {
		case <-f.readAll:
			return <-f.done
		case err := <-f.done:
			return err
		default:
			return nil
		}
	}
}

// filterInput is the input of the process. runText reads more only after it has
// written all complete lines, so the next Read after the mark is the time to
// report.
type filterInput struct {
	in    io.Reader
	mark  []byte
	to    io.WriteCloser
	buf   [32 << 10]byte
	held  int    // bytes at the start of buf that may be the start of the mark
	ready []byte // the part of buf to return next
	found bool
	err   error
}

func (f *filterInput) Read(p []byte) (int, error) {
	for len(f.ready) == 0 {
		if f.err != nil {
			return 0, f.err
		}
		if f.found && f.mark != nil {
			_, _ = f.to.Write([]byte{1})
			f.mark = nil
		}
		var n int
		n, f.err = f.in.Read(f.buf[f.held:])
		f.ready, f.held = f.buf[:f.held+n], 0
		if f.err != nil {
			f.to.Close()
		}
		if f.found {
			continue
		}
		if i := bytes.Index(f.ready, f.mark); i >= 0 {
			f.found = true
			f.ready = append(f.ready[:i], f.ready[i+len(f.mark):]...)
			continue
		}
		for k := min(len(f.mark)-1, len(f.ready)); k > 0 && f.err == nil; k-- {
			if bytes.HasSuffix(f.ready, f.mark[:k]) {
				f.held = k
				break
			}
		}
		if f.held > 0 {
			// What is held has to move to the start of buf, so the rest is copied.
			rest := bytes.Clone(f.ready[:len(f.ready)-f.held])
			copy(f.buf[:], f.ready[len(f.ready)-f.held:])
			f.ready = rest
		}
	}
	n := copy(p, f.ready)
	f.ready = f.ready[n:]
	return n, nil
}
