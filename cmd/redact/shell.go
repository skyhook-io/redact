package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// drainTime is how long to wait for the end of the output after everything that
// the command printed is out. Only a program that it left in the background makes
// it wait that long.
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
	var filters []*filter
	start := func(to *os.File) (*os.File, error) {
		f, err := startFilter(self, to)
		if err != nil {
			return nil, err
		}
		filters = append(filters, f)
		return f.in, nil
	}

	cmd := exec.Command(shell(), "-c", "--", command)
	cmd.Stdin = stdin
	stdout, err := start(out)
	if err != nil {
		return fail(err)
	}
	defer stdout.Close()
	stderr := stdout
	if !sameFile(out, errOut) { // as after 2>&1, where the order counts
		if stderr, err = start(errOut); err != nil {
			return fail(err)
		}
		defer stderr.Close()
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr

	// What stops this process is meant for the command. Ctrl-C reaches both, and
	// must not come twice, so that is only caught.
	signals := make(chan os.Signal, 4)
	for _, s := range forwarded {
		if !signal.Ignored(s) { // as after nohup
			signal.Notify(signals, s)
		}
	}
	defer signal.Stop(signals)
	if err := cmd.Start(); err != nil {
		return fail(err)
	}
	stdin.Close() // only the command reads it, so who writes it learns when it stops
	go func() {
		for s := range signals {
			if s != os.Interrupt {
				_ = cmd.Process.Signal(s) // fails if it has just ended
			}
		}
	}()
	err = cmd.Wait()
	signal.Stop(signals)
	for _, f := range filters {
		f.commandEnded()
	}
	for _, f := range filters {
		<-f.written
	}
	timeout, cancel := context.WithTimeout(context.Background(), drainTime)
	defer cancel()
	closed := false
	for _, f := range filters {
		ferr := f.wait(timeout)
		if brokenPipe(ferr) { // whoever read it has enough
			closed = true
		} else if ferr != nil {
			return fail(fmt.Errorf("some output of the command is missing: %w", ferr))
		}
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return fail(err)
	}
	if closed && cmd.ProcessState.Success() {
		return 128 + 13 // as if SIGPIPE had stopped it
	}
	return endLike(cmd.ProcessState)
}

// shell returns the shell that Claude Code was told to use or the user's, if it
// takes the same commands as sh, and otherwise the first of the usual ones that
// there is.
func shell() string {
	for _, sh := range []string{os.Getenv("CLAUDE_CODE_SHELL"), os.Getenv("SHELL")} {
		if base := strings.TrimSuffix(filepath.Base(sh), ".exe"); base == "bash" || base == "zsh" {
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
	// Windows can't tell two pipes apart.
	return err == nil && os.SameFile(x, y) && (runtime.GOOS != "windows" || x.Mode().IsRegular())
}

// asFiles returns the standard streams as the files that a command needs.
func asFiles(in io.Reader, out, errOut io.Writer) (i, o, e *os.File, ok bool) {
	i, ok1 := in.(*os.File)
	o, ok2 := out.(*os.File)
	e, ok3 := errOut.(*os.File)
	return i, o, e, ok1 && ok2 && ok3
}
