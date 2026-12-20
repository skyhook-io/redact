//go:build unix

package main

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"syscall"
	"time"
)

var forwarded = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}

func ownSession() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

// endLike returns the exit code of the command. If a signal stopped the command,
// it stops this process too: a script that runs it in a loop has to see that, or
// it would go on after Ctrl-C.
func endLike(st *os.ProcessState) int {
	ws, ok := st.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() {
		return st.ExitCode()
	}
	if slices.Contains(forwarded, os.Signal(ws.Signal())) {
		signal.Reset(ws.Signal())
		if syscall.Kill(os.Getpid(), ws.Signal()) == nil {
			time.Sleep(time.Second) // it doesn't get past this
		}
	}
	return 128 + int(ws.Signal()) // as a shell reports it
}

// brokenPipe says whether a process ended because nobody read its output.
func brokenPipe(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	ws, ok := exit.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled() && ws.Signal() == syscall.SIGPIPE
}
