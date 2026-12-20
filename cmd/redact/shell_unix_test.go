//go:build unix

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// Ctrl-C goes to the whole group. The command gets it once, as many take a second
// one for "stop right now", and a loop around it ends.
func TestCommandGetsCtrlC(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const script = `for i in 1 2; do "$1" -c "exec env -u REDACT_TEST_AS_COMMAND REDACT_TEST_COUNT_CTRL_C=1 '$1'"; done; echo went on`
	cmd := exec.Command("bash", "-c", script, "bash", self)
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

// countCtrlC is a program that says how often it got Ctrl-C, and ends by it.
func countCtrlC() {
	got := make(chan os.Signal, 9)
	signal.Notify(got, os.Interrupt)
	fmt.Println("ready")
	time.Sleep(500 * time.Millisecond)
	fmt.Println("got", len(got))
	signal.Reset(os.Interrupt)
	_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	time.Sleep(time.Second)
}

func TestCommandClosesItsInput(t *testing.T) {
	cmd := program(t, "-c", "exec <&-; echo closed; sleep 2")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(out).ReadString('\n'); line != "closed\n" {
		t.Errorf("got %q, %v", line, err)
	}
	// redact closes its own end right after the command has started.
	for end := time.Now().Add(time.Second); err == nil && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		_, err = in.Write([]byte("x"))
	}
	if err == nil {
		t.Error("the input is still open")
	}
	if err := cmd.Wait(); err != nil {
		t.Error(err)
	}
}
