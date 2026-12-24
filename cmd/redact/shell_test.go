package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The test program is also the command, for tests that need a real process.
func TestMain(m *testing.M) {
	if os.Getenv("REDACT_TEST_AS_COMMAND") != "" {
		main()
	}
	if os.Getenv("REDACT_TEST_COUNT_CTRL_C") != "" {
		countCtrlC()
	}
	// Keep the developer's personal rules out of the CLI fixtures. Child
	// processes above inherit the test's home when exercising custom rules.
	os.Unsetenv("HOME")
	os.Unsetenv("USERPROFILE")
	os.Exit(m.Run())
}

func program(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a Unix shell")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, args...)
	cmd.Env = append(os.Environ(), "REDACT_TEST_AS_COMMAND=1")
	return cmd
}

// shellRun runs redact -c with files as its output, as Claude Code does.
func shellRun(t *testing.T, command string) (stdout, stderr string, code int) {
	t.Helper()
	dir := t.TempDir()
	o, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	e, err := os.Create(filepath.Join(dir, "err"))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	cmd := program(t, "-c", command)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader("from stdin\n"), o, e
	_ = cmd.Run()
	return read(t, o.Name()), read(t, e.Name()), cmd.ProcessState.ExitCode()
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCommand(t *testing.T) {
	for _, tc := range []struct {
		name, command, out, err string
		code                    int
	}{
		{"succeeds", "echo DB_PASSWORD=hunter2", "DB_PASSWORD=[REDACTED]\n", "", 0},
		{"fails", "echo DB_PASSWORD=hunter2; exit 3", "DB_PASSWORD=[REDACTED]\n", "", 3},
		{"standard error", "echo fine; echo DB_PASSWORD=hunter2 >&2", "fine\n", "DB_PASSWORD=[REDACTED]\n", 0},
		{"no final newline", "printf DB_PASSWORD=hunter2", "DB_PASSWORD=[REDACTED]", "", 0},
		{"reads standard input", "cat", "from stdin\n", "", 0},
		{"is killed", "echo so far; kill -9 $$", "so far\n", "", 137},
		{"is empty", "", "", "", 0},
		{"starts with a dash", "-x 2>/dev/null", "", "", 127},
		{"keeps files as they are", `f=$(mktemp); echo DB_PASSWORD=hunter2 > "$f"; wc -c < "$f" | tr -d " "; rm "$f"`, "20\n", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, errOut, code := shellRun(t, tc.command)
			if out != tc.out || errOut != tc.err || code != tc.code {
				t.Errorf("got %q, %q, exit %d; want %q, %q, exit %d", out, errOut, code, tc.out, tc.err, tc.code)
			}
		})
	}
}

func TestCommandWritesAllOfALongOutput(t *testing.T) {
	out, _, code := shellRun(t, "i=0; while [ $i -lt 20000 ]; do echo line $i; i=$((i+1)); done")
	if n := strings.Count(out, "\n"); n != 20000 || code != 0 || !strings.HasSuffix(out, "line 19999\n") {
		t.Errorf("got %d lines, exit %d", n, code)
	}
}

// Standard output and standard error in one file keep their order.
func TestCommandKeepsTheOrder(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "both"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := program(t, "-c", "for i in 1 2 3 4 5; do echo out $i; echo err $i >&2; done")
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	want := "out 1\nerr 1\nout 2\nerr 2\nout 3\nerr 3\nout 4\nerr 4\nout 5\nerr 5\n"
	if got := read(t, f.Name()); got != want {
		t.Errorf("got %q", got)
	}
}

// What a command leaves in the background goes on, redacted, and isn't waited for.
func TestCommandWithSomethingInTheBackground(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := program(t, "-c", "unsetopt bg_nice 2>/dev/null; (sleep 4; echo DB_PASSWORD=hunter2; echo end) & echo started")
	cmd.Stdout, cmd.Stderr = f, f
	start := time.Now()
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 3500*time.Millisecond {
		t.Errorf("it waited %v", took)
	}
	if got := read(t, f.Name()); got != "started\n" {
		t.Errorf("got %q at first", got)
	}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if strings.HasSuffix(read(t, f.Name()), "end\n") {
			break
		}
	}
	if got, want := read(t, f.Name()), "started\nDB_PASSWORD=[REDACTED]\nend\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Stopping it stops the command, and what was printed until then is kept.
func TestCommandIsStopped(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := program(t, "-c", "echo DB_PASSWORD=hunter2; exec sleep 60")
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline) && read(t, f.Name()) == ""; {
		time.Sleep(20 * time.Millisecond)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if st := cmd.ProcessState.String(); st != "signal: terminated" {
		t.Errorf("it ended with %s", st)
	}
	if got := read(t, f.Name()); got != "DB_PASSWORD=[REDACTED]\n" {
		t.Errorf("got %q", got)
	}
}

// It doesn't end before all output is out, also if whoever reads it takes longer
// than drainTime, and also if there is something in the background.
func TestCommandOutputIsComplete(t *testing.T) {
	const n = 400000 // more than fits into the pipes
	for _, end := range []string{"", "; echo", "; echo; sleep 4 &"} {
		t.Run(end, func(t *testing.T) {
			t.Parallel()
			cmd := program(t, "-c", "{ head -c "+strconv.Itoa(n)+" /dev/zero | tr '\\0' a; }"+end)
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			var ended atomic.Bool
			go func() {
				_, _ = cmd.Process.Wait()
				ended.Store(true)
			}()
			time.Sleep(drainTime + 500*time.Millisecond)
			if ended.Load() {
				t.Error("it has ended, and nobody has read its output yet")
			}
			if got, err := io.ReadAll(out); err != nil || len(strings.TrimSuffix(string(got), "\n")) != n {
				t.Errorf("%d bytes, %v", len(got), err)
			}
		})
	}
}

// The same for an error message while something holds the other stream. Which of
// the two is noticed first is up to chance, so it runs a few times.
func TestCommandErrorsAreComplete(t *testing.T) {
	const n = 400000
	for i := range 6 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			cmd := program(t, "-c", "sleep 4 2>/dev/null & { head -c "+strconv.Itoa(n)+" /dev/zero | tr '\\0' a; } >&2")
			errOut, err := cmd.StderrPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			var ended atomic.Bool
			go func() {
				_, _ = cmd.Process.Wait()
				ended.Store(true)
			}()
			time.Sleep(drainTime + 500*time.Millisecond)
			if ended.Load() {
				t.Error("it has ended, and nobody has read its errors yet")
			}
			if got, err := io.ReadAll(errOut); err != nil || len(got) < n {
				t.Errorf("%d bytes, %v", len(got), err)
			}
		})
	}
}

// The mark is taken out, wherever the reads cut it.
func TestFilterInput(t *testing.T) {
	const mark = "\x00MARK\x00"
	for _, in := range []string{mark, "a\nb" + mark + "c\n", "a" + mark, mark + "\n", "\x00MAR\n" + mark, "\x00\x00" + mark + mark[:3], "no mark\x00MA"} {
		want := strings.Replace(in, mark, "", 1)
		for size := 1; size <= len(in); size++ {
			var said closeBuffer
			f := &filterInput{in: &pieces{in, size}, mark: []byte(mark), to: &said}
			got, err := io.ReadAll(f)
			if err != nil || string(got) != want {
				t.Errorf("%q by %d: %q, %v", in, size, got, err)
			}
			if said.Len() != strings.Count(in, mark) || !said.closed {
				t.Errorf("%q by %d: said %d, closed %v", in, size, said.Len(), said.closed)
			}
		}
	}
}

type pieces struct {
	s string
	n int
}

func (r *pieces) Read(p []byte) (int, error) {
	if r.s == "" {
		return 0, io.EOF
	}
	n := copy(p, r.s[:min(r.n, len(r.s))])
	r.s = r.s[n:]
	return n, nil
}

type closeBuffer struct {
	bytes.Buffer
	closed bool
}

func (b *closeBuffer) Close() error { b.closed = true; return nil }

func TestCommandArguments(t *testing.T) {
	for _, args := range [][]string{{"-c"}, {"-c", "echo", "more"}, {"-c", "echo", "--json"}, {"--explain", "-c", "echo"}, {"install"}, {"install", "cursor"}, {"hook", "x"}} {
		var out, errOut bytes.Buffer
		if code := run(args, strings.NewReader(""), &out, &errOut); code != 2 || out.Len() > 0 || errOut.Len() == 0 {
			t.Errorf("%q: exit %d, %q, %q", args, code, out.String(), errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"--version"}, nil, &out, &errOut); code != 0 || !strings.HasPrefix(out.String(), "redact ") || len(out.String()) < len("redact x\n") {
		t.Errorf("--version: exit %d, %q", code, out.String())
	}
}

// When nobody reads on, it ends like any other command, without a message.
func TestCommandWithAClosedReader(t *testing.T) {
	cmd := program(t, "-c", "yes")
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	out.Close()
	_ = cmd.Wait()
	if code := cmd.ProcessState.ExitCode(); code == 0 || code == 1 || strings.Contains(errOut.String(), "redact:") {
		t.Errorf("exit %d, %q", code, errOut.String())
	}
}
