package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exampleRules = `{"fields":["internal_ref"],"patterns":{"acme":"acme_[a-z]+"}}`

func rulesFile(t *testing.T, raw string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".config", "redact")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCustomModes(t *testing.T) {
	path := rulesFile(t, exampleRules)
	other := filepath.Join(t.TempDir(), "other.json")
	if err := os.WriteFile(other, []byte(`{"fields":["other"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args     []string
		in, want string
		code     int
	}{
		{nil, "internal_ref=one password=hunter2", "internal_ref=[REDACTED] password=[REDACTED]", 0},
		{[]string{"--config", other}, "internal_ref=ok other=yes", "internal_ref=ok other=[REDACTED]", 0},
		{[]string{"--check"}, "acme_ok", "", 1},
		{[]string{"--check"}, "ok", "", 0},
		{[]string{"--explain"}, "internal_ref: \"[REDACTED]\n  [REDACTED]\"", "", 0},
		{[]string{"--explain"}, "internal_ref: \"[REDACTED]\n  still-secret\"", "2:3 custom-field\n", 0},
		{[]string{"--config", path, "--explain"}, "internal_ref=one\nacme_test", "1:14 custom-field\n2:1 custom.acme\n", 0},
		{[]string{"--json"}, `{"internal_ref":"ok"}`, "{\"internal_ref\":\"[REDACTED]\"}\n", 0},
		{[]string{"--jsonl", "--check"}, `{"x":"acme_ok"}`, "", 1},
		{[]string{"--jsonl", "--explain"}, "{}\n{\"x\":\"acme_ok\"}", "2:x custom.acme\n", 0},
	} {
		var out, stderr bytes.Buffer
		code := run(tc.args, strings.NewReader(tc.in), &out, &stderr)
		if code != tc.code || out.String() != tc.want || stderr.Len() != 0 {
			t.Errorf("%v: exit %d, %q stderr %q", tc.args, code, &out, &stderr)
		}
	}
}

func TestCustomHooks(t *testing.T) {
	for _, raw := range []string{exampleRules, `{"patterns":{"oops":"private["}}`} {
		path := rulesFile(t, raw)
		for _, agent := range []string{"claude-code", "codex"} {
			var out, stderr bytes.Buffer
			in := `{"hook_event_name":"PostToolUse","tool_response":{"content":[{"text":"acme_example"}],"structuredContent":{"internal_ref":"abcdef"}}}`
			code := run([]string{"hook", agent}, strings.NewReader(in), &out, &stderr)
			s := out.String()
			if code != 0 || strings.Contains(s, "abcdef") || strings.Contains(s, "acme_example") || strings.Contains(s, path) || strings.Contains(s, "private") || stderr.Len() != 0 {
				t.Fatalf("%d: %s %s", code, s, &stderr)
			}
			if raw == exampleRules && strings.Count(s, "[REDACTED]") != 2 || raw != exampleRules && !strings.Contains(s, "hidden") {
				t.Errorf("%s: %s", agent, s)
			}
		}
	}
}

func TestCustomBrokenConfigLink(t *testing.T) {
	for _, component := range []string{".config", ".config/redact", ".config/redact/rules.json"} {
		t.Run(component, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			link := filepath.Join(home, component)
			if err := os.MkdirAll(filepath.Dir(link), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(home, "missing"), link); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			var out, stderr bytes.Buffer
			if code := run(nil, strings.NewReader("internal_ref=abc"), &out, &stderr); code != 2 || out.Len() != 0 || !strings.Contains(stderr.String(), link) {
				t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), stderr.String())
			}
		})
	}
}

func TestCustomNonDirectoryParent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	path := filepath.Join(home, ".config")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(nil, false); err != nil {
		t.Fatal(err)
	}
	explicit := filepath.Join(path, "redact", "rules.json")
	if _, err := loadConfig(&explicit, false); err == nil {
		t.Fatal("ignored missing explicit file")
	}
}

func TestCustomDevNullHome(t *testing.T) {
	t.Setenv("HOME", os.DevNull)
	t.Setenv("USERPROFILE", os.DevNull)
	if _, err := loadConfig(nil, false); err != nil {
		t.Fatal(err)
	}
}

func TestCustomInvalid(t *testing.T) {
	for _, raw := range []string{"", "null", "[]", "{}", `{"fields":[]}`, `{"fields":null}`, `{"fields":[1]}`, `{"fields":["okok"],"fields":["next"]}`, `{"patterns":{"foo":"xyz","foo":"abc"}}`, `{"unknown":true}`, `{"fields":["aBc","abc"]}`, `{"patterns":{"acme":"[a-z]+"}}`, `{"patterns":{"id":"veryprivate["}}`, string([]byte{0xff}), strings.Repeat(" ", maxConfigBytes) + exampleRules} {
		if _, err := parseConfig([]byte(raw), false); err == nil || strings.Contains(err.Error(), "veryprivate") {
			t.Fatalf("bad config %.60q: %v", raw, err)
		}
	}
	rulesFile(t, "{")
	for _, args := range [][]string{nil, {"--config", ""}, {"--config", t.TempDir()}, {"--check", "--config", filepath.Join(t.TempDir(), "missing")}} {
		var out, stderr bytes.Buffer
		if code := run(args, strings.NewReader("do not print"), &out, &stderr); code != 2 || out.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("args %v: %d %q %q", args, code, &out, &stderr)
		}
	}
}

func TestCustomShell(t *testing.T) {
	path := rulesFile(t, strings.Repeat(" ", 60000)+exampleRules)
	cmd := program(t, "--config", path, "-c", `echo '{}' > `+shellQuote(path)+`; echo 'internal_ref=abc'; echo 'acme_xyz' >&2; exit 7`)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 7 || out.String() != "internal_ref=[REDACTED]\n" || stderr.String() != "[REDACTED]\n" {
		t.Fatalf("command %v %q %q", err, &out, &stderr)
	}
	marker := filepath.Join(t.TempDir(), "ran")
	cmd = program(t, "--config", path+".missing", "-c", "touch "+shellQuote(marker))
	if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 2 {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("invalid config ran command")
	}
}

func FuzzCustomConfig(f *testing.F) {
	f.Add([]byte(exampleRules))
	f.Add([]byte(`{"patterns":{"id":"xyz.+"}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if cfg, err := parseConfig(b, false); err == nil {
			cfg.rules.Text("abc=hello xyz_sample\nacme_abc")
		}
	})
}
