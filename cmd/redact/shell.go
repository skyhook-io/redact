package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"time"
)

// drainTime is how long to wait for the last output after the command is done.
// Only a program that it left in the background makes it wait that long.
const drainTime = time.Second

// runCommand runs a shell command with its output redacted, and returns its
// exit code. Standard output and standard error stay apart. The command has no
// terminal, and a line comes out once it is complete.
//
// The output goes through other redact processes, not through this one, so that
// what the command leaves in the background can go on writing after this one
// has exited, and still has its output redacted.
func runCommand(command string, stdin, out, errOut *os.File) int {
	fail := func(err error) int {
		fmt.Fprintf(errOut, "redact: %v\n", err)
		return 1
	}
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	var filters []*exec.Cmd
	filter := func(to *os.File) (*os.File, error) {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		defer r.Close()
		f := exec.Command(self)
		f.Stdin, f.Stdout = r, to    // not errOut, which it would keep open
		f.SysProcAttr = ownSession() // outlives what stops the command
		if err := f.Start(); err != nil {
			w.Close()
			return nil, err
		}
		filters = append(filters, f)
		return w, nil
	}

	cmd := exec.Command(shell(), "-c", "--", command)
	cmd.Stdin = stdin
	stdout, err := filter(out)
	if err != nil {
		return fail(err)
	}
	defer stdout.Close()
	stderr := stdout
	if !sameFile(out, errOut) { // as after 2>&1, where the order counts
		if stderr, err = filter(errOut); err != nil {
			return fail(err)
		}
		defer stderr.Close()
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr

	// What stops this process is meant for the command. Ctrl-C reaches both, and
	// must not come twice, so that is only caught.
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, forwarded...)
	defer signal.Stop(signals)
	if err := cmd.Start(); err != nil {
		return fail(err)
	}
	go func() {
		for s := range signals {
			if s != os.Interrupt {
				_ = cmd.Process.Signal(s) // fails if it has just ended
			}
		}
	}()
	err = cmd.Wait()
	signal.Stop(signals)
	stdout.Close()
	stderr.Close()

	done := make(chan error, len(filters))
	for _, f := range filters {
		go func() { done <- f.Wait() }()
	}
	timeout := time.After(drainTime)
wait:
	for range filters {
		select {
		case ferr := <-done:
			if ferr != nil && !brokenPipe(ferr) { // whoever read it has enough
				return fail(fmt.Errorf("some output of the command is missing: %w", ferr))
			}
		case <-timeout:
			break wait
		}
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return fail(err)
	}
	return endLike(cmd.ProcessState)
}

// shell returns the shell that Claude Code was told to use or the user's, if it
// takes the same commands as sh, and otherwise the first of the usual ones that
// there is.
func shell() string {
	for _, sh := range []string{os.Getenv("CLAUDE_CODE_SHELL"), os.Getenv("SHELL")} {
		if base := filepath.Base(sh); base == "bash" || base == "zsh" {
			if path, err := exec.LookPath(sh); err == nil {
				return path
			}
		}
	}
	for _, sh := range []string{"zsh", "bash"} { // in the order of Claude Code
		if path, err := exec.LookPath(sh); err == nil {
			return path
		}
	}
	return "sh"
}

func sameFile(a, b *os.File) bool {
	x, err := a.Stat()
	if err != nil {
		return false
	}
	y, err := b.Stat()
	return err == nil && os.SameFile(x, y)
}

// asFiles returns the standard streams as the files that a command needs.
func asFiles(in io.Reader, out, errOut io.Writer) (i, o, e *os.File, ok bool) {
	i, ok1 := in.(*os.File)
	o, ok2 := out.(*os.File)
	e, ok3 := errOut.(*os.File)
	return i, o, e, ok1 && ok2 && ok3
}
