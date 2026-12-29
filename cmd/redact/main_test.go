package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skyhook-io/redact/internal/cases"
)

func expandTest(t *testing.T, s string) string {
	t.Helper()
	v, err := cases.Expand(s, t.Name())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestRunBasicAndNoFinalNewline(t *testing.T) {
	tok := expandTest(t, "AKIA{{upper 16}}")

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty", input: "", want: ""},
		{name: "clean no newline", input: "hello world", want: "hello world"},
		{name: "secret no trailing newline", input: "seen " + tok, want: "seen [REDACTED]"},
		{name: "multiline with final line without newline", input: "line1\nseen " + tok + " end", want: "line1\nseen [REDACTED] end"},
		{name: "multiline with trailing newline", input: "seen " + tok + "\nplain\n", want: "seen [REDACTED]\nplain\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := run(nil, strings.NewReader(tc.input), &out, &errOut)
			if code != 0 {
				t.Fatalf("exit %d, stderr=%q", code, errOut.String())
			}
			if errOut.Len() != 0 {
				t.Fatalf("unexpected stderr: %q", errOut.String())
			}
			if out.String() != tc.want {
				t.Fatalf("got %q, want %q", out.String(), tc.want)
			}
		})
	}
}

func TestRunLongLineAndPEMStream(t *testing.T) {
	tok := expandTest(t, "ghp_{{github 36}}")
	b64 := expandTest(t, "{{base64 64}}")

	longLine := strings.Repeat("a", 200*1024) + " " + tok + "\n"
	pemBlock := "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n"
	input := longLine + pemBlock + "tail without newline"

	var out, errOut bytes.Buffer
	code := run(nil, strings.NewReader(input), &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d, stderr=%q", code, errOut.String())
	}
	want := strings.Repeat("a", 200*1024) + " [REDACTED]\n[REDACTED]\ntail without newline"
	if got := out.String(); got != want {
		t.Fatalf("got %d bytes ending in %q, want %d", len(got), got[max(0, len(got)-80):], len(want))
	}
}

func TestRunLiveFlush(t *testing.T) {
	tok := expandTest(t, "AKIA{{upper 16}}")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errOut bytes.Buffer

	done := make(chan int, 1)
	go func() {
		code := run(nil, inR, outW, &errOut)
		outW.Close()
		done <- code
	}()

	reader := bufio.NewReader(outR)
	readLine := func() string {
		t.Helper()
		ch := make(chan string, 1)
		errCh := make(chan error, 1)
		go func() {
			s, err := reader.ReadString('\n')
			if err != nil {
				errCh <- err
				return
			}
			ch <- s
		}()
		select {
		case s := <-ch:
			return s
		case err := <-errCh:
			t.Fatalf("read error: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for live flushed line")
		}
		return ""
	}

	if _, err := io.WriteString(inW, "first "+tok+"\n"); err != nil {
		t.Fatal(err)
	}
	if got := readLine(); got != "first [REDACTED]\n" {
		t.Fatalf("line 1: got %q, want %q", got, "first [REDACTED]\n")
	}

	if _, err := io.WriteString(inW, "second plain\n"); err != nil {
		t.Fatal(err)
	}
	if got := readLine(); got != "second plain\n" {
		t.Fatalf("line 2: got %q, want %q", got, "second plain\n")
	}

	// A line is written even if the start of the next one came with it.
	if _, err := io.WriteString(inW, "third\nfour"); err != nil {
		t.Fatal(err)
	}
	if got := readLine(); got != "third\n" {
		t.Fatalf("line 3: got %q", got)
	}
	if _, err := io.WriteString(inW, "th\n"); err != nil {
		t.Fatal(err)
	}
	if got := readLine(); got != "fourth\n" {
		t.Fatalf("line 4: got %q", got)
	}

	inW.Close()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d, stderr=%q", code, errOut.String())
	}
}

func TestExplainEscapedDelimiters(t *testing.T) {
	in := `password\u003dhunter2` + "\n" + `postgres://app:pass\u003dword@db/shop`
	var out, errOut bytes.Buffer
	code := run([]string{"--explain"}, strings.NewReader(in), &out, &errOut)
	if code != 0 || out.String() != "1:15 named-value\n2:16 url-password\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}

func TestRunExplain(t *testing.T) {
	aws := expandTest(t, "AKIA{{upper 16}}")
	jwt := expandTest(t, "{{jwt}}")
	b64 := expandTest(t, "{{base64 64}}")

	input := "clean line\n" +
		"a " + aws + " and " + jwt + "\n" +
		"-----BEGIN PRIVATE KEY-----\n" +
		b64 + "\n" +
		"-----END PRIVATE KEY-----\n"

	var out, errOut bytes.Buffer
	code := run([]string{"--explain"}, strings.NewReader(input), &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d, stderr=%q", code, errOut.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", errOut.String())
	}
	got := out.String()
	// Verify no input content or secret material ever appears in --explain output.
	for _, leak := range []string{aws, jwt, b64, "clean line", "BEGIN PRIVATE KEY"} {
		if strings.Contains(got, leak) {
			t.Fatalf("--explain leaked %q in output:\n%s", leak, got)
		}
	}
	want := "2:3 aws-access-key-id\n" +
		"2:28 jwt\n" +
		"3:1 private-key\n" +
		"4:1 private-key\n" +
		"5:1 private-key\n"
	if got != want {
		t.Fatalf("--explain mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRunHelpAndArgErrors(t *testing.T) {
	t.Run("help", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := run([]string{"-h"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("exit %d, stderr=%q", code, errOut.String())
		}
		help := out.String()
		if !strings.Contains(help, "Examples:") || !strings.Contains(help, "--explain") || !strings.Contains(help, "kubectl logs") {
			t.Fatalf("help missing expected content:\n%s", help)
		}
	})

	t.Run("alone in a terminal", func(t *testing.T) {
		defer func(was func(any) bool) { isTerminal = was }(isTerminal)
		isTerminal = func(any) bool { return true }
		var out, errOut bytes.Buffer
		if code := run(nil, strings.NewReader("password=hunter2\n"), &out, &errOut); code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "echo 'password=hunter2' | redact") {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
		}
		if code := run([]string{"--json"}, strings.NewReader("{}"), &out, &errOut); code != 0 || out.String() != "{}\n" {
			t.Fatalf("with a flag it reads: exit %d, stdout %q", code, out.String())
		}
	})

	t.Run("/dev/null is no terminal", func(t *testing.T) {
		null, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer null.Close()
		var out, errOut bytes.Buffer
		if code := run(nil, null, &out, &errOut); code != 0 || out.Len() != 0 || errOut.Len() != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
		}
	})

	t.Run("unknown flag", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := run([]string{"--bogus"}, strings.NewReader(""), &out, &errOut)
		if code != 2 {
			t.Fatalf("exit %d, want 2", code)
		}
		if errOut.Len() == 0 {
			t.Fatal("expected error message on stderr")
		}
		if out.Len() != 0 {
			t.Fatalf("unexpected stdout: %q", out.String())
		}
	})

	t.Run("too many files", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := run([]string{"file.log", "more.log"}, strings.NewReader(""), &out, &errOut)
		if code != 2 {
			t.Fatalf("exit %d, want 2", code)
		}
		if !strings.Contains(errOut.String(), "one input file") {
			t.Fatalf("stderr missing arg name: %q", errOut.String())
		}
	})
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

type errWriter struct{ err error }

func (e errWriter) Write([]byte) (int, error) { return 0, e.err }

func TestRunIOErrors(t *testing.T) {
	t.Run("read error", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := run(nil, errReader{errors.New("boom read")}, &out, &errOut)
		if code != 1 {
			t.Fatalf("exit %d, want 1", code)
		}
		if !strings.Contains(errOut.String(), "boom read") {
			t.Fatalf("stderr missing read error: %q", errOut.String())
		}
	})

	t.Run("write error", func(t *testing.T) {
		var errOut bytes.Buffer
		code := run(nil, strings.NewReader("hello\n"), errWriter{errors.New("boom write")}, &errOut)
		if code != 1 {
			t.Fatalf("exit %d, want 1", code)
		}
		if !strings.Contains(errOut.String(), "boom write") {
			t.Fatalf("stderr missing write error: %q", errOut.String())
		}
	})
}

func TestInputFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "example file.json")
	const input = "{\"password\":\"hunter2\"}"
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{path}, 0, `{"password":"[REDACTED]"}`},
		{[]string{"--check", path}, 1, ""},
		{[]string{path, "--check"}, 2, ""},
		{[]string{"--json", path}, 0, "{\"password\":\"[REDACTED]\"}\n"},
		{[]string{"--json", "--explain", path}, 0, "password named-value\n"},
		{[]string{"--jsonl", "--explain", path}, 0, "1:password named-value\n"},
		{[]string{"-"}, 0, "stdin"},
		{[]string{path + ".missing"}, 1, ""},
		{[]string{dir}, 1, ""},
		{[]string{"-c", "true", path}, 2, ""},
		{[]string{"--version", path}, 2, ""},
	} {
		var out, stderr bytes.Buffer
		code := run(tt.args, strings.NewReader("stdin"), &out, &stderr)
		if code != tt.code || out.String() != tt.want || (code == 0 || tt.args[0] == "--check") != (stderr.Len() == 0) {
			t.Errorf("%q: exit %d, out %q, stderr %q", tt.args, code, out.String(), stderr.String())
		}
	}
	dst, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if code := run([]string{path}, strings.NewReader(""), dst, io.Discard); code == 0 {
		t.Error("accepted same output file")
	}
	if code := run([]string{"--check", path}, strings.NewReader(""), dst, io.Discard); code != 1 {
		t.Errorf("silent check with the same output file exited %d, want 1", code)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != input {
		t.Fatalf("input changed: %q %v", b, err)
	}
}

func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		flags []string
		input string
		want  int
	}{
		{nil, "", 0},
		{nil, "password=[REDACTED]", 0},
		{nil, "some log\npassword=hunter2", 1},
		{nil, "apiVersion: v1\ndata:\n  field: dGVzdA==\nkind: Secret", 1},
		{[]string{"--json"}, `{"z": 2, "a": [null,{},[]]}`, 0},
		{[]string{"--json"}, `{"password":"[REDACTED]"}`, 0},
		{[]string{"--json"}, `{"password":"hunter2"}`, 1},
		{[]string{"--json"}, `{"password":"hunter2"`, 2},
		{[]string{"--explain"}, "password=hunter2", 2},
		{[]string{"-c", "true"}, "", 2},
		{[]string{"--version"}, "", 2},
		{[]string{filepath.Join(t.TempDir(), "missing")}, "", 2},
	} {
		var out, errs bytes.Buffer
		code := run(append([]string{"--check"}, tc.flags...), strings.NewReader(tc.input), &out, &errs)
		if code != tc.want || out.Len() != 0 || (code == 2) != (errs.Len() > 0) || strings.Contains(errs.String(), "hunter2") {
			t.Errorf("%v %q: got code %d, out %q, err %q", tc.flags, tc.input, code, out.String(), errs.String())
		}
	}
	bad := io.MultiReader(strings.NewReader("password=hunter2\n"), errReader{io.ErrUnexpectedEOF})
	if code := run([]string{"--check"}, bad, io.Discard, io.Discard); code != 2 {
		t.Errorf("read error after match: exit %d", code)
	}
}
