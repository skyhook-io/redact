//go:build unix

package main

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// Ctrl-C goes to the whole group. The command gets it once, as many take a second
// one for "stop right now", and a loop around it ends.
func TestCommandGetsCtrlC(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const trap = `n=0; trap "n=\$((n+1))" INT; echo ready; for i in 1 2 3 4 5; do sleep 0.1; done; echo got $n; trap - INT; kill -INT $$`
	cmd := exec.Command("bash", "-c", `for i in 1 2; do "$1" -c "$2"; done; echo went on`, "bash", self, trap)
	cmd.Env = append(os.Environ(), "REDACT_TEST_AS_COMMAND=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	r := bufio.NewReader(out)
	if line, err := r.ReadString('\n'); line != "ready\n" {
		t.Fatalf("%q, %v", line, err)
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(r)
	_ = cmd.Wait()
	if string(rest) != "got 1\n" {
		t.Errorf("%q", rest)
	}
}
