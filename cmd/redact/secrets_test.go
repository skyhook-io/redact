package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSecretEnv(t *testing.T) {
	rulesFile(t, exampleRules)
	t.Setenv("DEMO_A", "bluebird")
	t.Setenv("INPUT_API-KEY.2", "12345678")
	for _, tc := range []struct {
		args     []string
		in, want string
		code     int
	}{
		{nil, "a bluebird 12345678 internal_ref=abc password=hunter2", "a [REDACTED] [REDACTED] internal_ref=[REDACTED] password=[REDACTED]", 0},
		{[]string{"--check"}, "bluebird", "", 1},
		{[]string{"--check"}, "blueBird", "", 0},
		{[]string{"--explain"}, "\x1b[31mbluebird", "1:6 known-value\n", 0},
		{[]string{"--explain"}, "x bluebird", "1:3 known-value\n", 0},
		{[]string{"--json"}, `{"a":"x blue\u0062ird","n":123456789}`, "{\"a\":\"x [REDACTED]\",\"n\":\"[REDACTED]\"}\n", 0},
		{[]string{"--jsonl", "--explain"}, "{}\n{\"a\":\"bluebird\"}", "2:a known-value\n", 0},
	} {
		var out, stderr bytes.Buffer
		args := append([]string{"--secret-env", "DEMO_A", "--secret-env=INPUT_API-KEY.2", "--secret-env=DEMO_A"}, tc.args...)
		if code := run(args, strings.NewReader(tc.in), &out, &stderr); code != tc.code || out.String() != tc.want || stderr.Len() != 0 {
			t.Errorf("%v: exit %d stdout %q stderr %q", args, code, &out, &stderr)
		}
	}
}

func TestSecretEnvRejected(t *testing.T) {
	values := []string{"", "small", "demo\nvalue", "demo\rvalue", "REDACTED"}
	if runtime.GOOS != "windows" { // Windows uses UTF-16 and limits variable size.
		values = append(values, "demo-\xff-bird", strings.Repeat("x", 65537))
	}
	for _, v := range values {
		t.Setenv("DEMO_VALUE", v)
		var out, stderr bytes.Buffer
		in := strings.NewReader("do not read")
		if code := run([]string{"--secret-env", "DEMO_VALUE"}, in, &out, &stderr); code != 2 || out.Len() != 0 || in.Len() == 0 || stderr.Len() == 0 || len(v) > 0 && strings.Contains(stderr.String(), v) {
			t.Errorf("len %d: exit %d stdout %q stderr %q", len(v), code, &out, &stderr)
		}
	}
	for _, name := range []string{"", "bad name", "1wrong", "UNSET_REDACT_TEST_DEMO"} {
		var out, stderr bytes.Buffer
		if code := run([]string{"--secret-env=" + name}, strings.NewReader("hidden"), &out, &stderr); code != 2 || out.Len() != 0 || name != "" && strings.Contains(stderr.String(), name) {
			t.Errorf("exit %d stdout %q stderr %q", code, &out, &stderr)
		}
	}
}

func TestSecretEnvDiagnostics(t *testing.T) {
	t.Setenv("DEMO_VALUE", "bluebird")
	rulesFile(t, `{"patterns":{"bluebird":"example_[0-9]+"}}`)
	for _, args := range [][]string{{"--jsonl"}, {"--jsonl", "--explain"}, {"--jsonl", "--check"}, {"--json", "--explain"}, {"--config", "bluebird"}, {"--ids=bluebird"}, {"bluebird"}} {
		var out, stderr bytes.Buffer
		in := strings.NewReader("{}\n{\"blue\\u0062ird\":1}\n42\n")
		if args[0] == "--json" {
			in.Reset(`{"blue\u0062ird":1}`)
		}
		code := run(append([]string{"--secret-env", "DEMO_VALUE"}, args...), in, &out, &stderr)
		if code == 0 || strings.Contains(stderr.String(), "---") || strings.Contains(stderr.String()+out.String(), "bluebird") || stderr.Len() == 0 || out.Len() != 0 && out.String() != "{}\n" {
			t.Errorf("%v: exit %d stdout %q stderr %q", args, code, &out, &stderr)
		}
	}
	var out, stderr bytes.Buffer
	if code := run([]string{"--secret-env", "DEMO_VALUE", "--explain"}, strings.NewReader("example_123"), &out, &stderr); code != 0 || out.String() != "1:1 [REDACTED]\n" {
		t.Fatal(code, &out, &stderr)
	}
}

func TestSecretEnvShell(t *testing.T) {
	rulesFile(t, exampleRules)
	t.Setenv("DEMO_VALUE", "bluebird")
	t.Setenv("DEMO_LONG", strings.Repeat("x", 48000))
	cmd := program(t, "--ids", "--secret-env", "DEMO_VALUE", "--secret-env", "DEMO_LONG", "-c", `echo "$DEMO_VALUE"; echo "$DEMO_VALUE" >&2; echo internal_ref=bluebird; echo "$DEMO_LONG" >&2`)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	errs := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	if err != nil || len(lines) != 2 || len(errs) != 2 || !strings.HasPrefix(lines[0], "[REDACTED-") || lines[0] != errs[0] || lines[1] != "internal_ref="+lines[0] || !strings.HasPrefix(errs[1], "[REDACTED-") || len(errs[1]) != len(lines[0]) {
		t.Fatalf("shell: %v %.90q %.90q", err, out.String(), stderr.String())
	}
	marker := filepath.Join(t.TempDir(), "ran")
	cmd = program(t, "--secret-env", "UNSET_REDACT_TEST_DEMO", "-c", "touch "+shellQuote(marker))
	if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 2 {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("command ran despite invalid environment")
	}
}
