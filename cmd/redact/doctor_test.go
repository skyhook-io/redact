package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctor(t *testing.T) {
	t.Setenv(projectName, "")
	dir := claudeDir(t, "")
	var out bytes.Buffer
	if code := run([]string{"doctor"}, nil, &out, &out); code != 1 || !strings.Contains(out.String(), "redact install codex") {
		t.Fatalf("before install: exit %d, %s", code, &out)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("doctor created the settings directory")
	}
	if code := run([]string{"doctor", "unknown"}, nil, &out, &out); code != 2 {
		t.Errorf("unknown agent: exit %d", code)
	}
	mustRun(t, "install", "codex")
	settings := filepath.Join(dir, "hooks.json")
	before := read(t, settings)
	if got := mustRun(t, "doctor"); !strings.Contains(got, "/hooks") || !strings.Contains(got, "claude-code: no redact hook") {
		t.Errorf("one agent: %s", got)
	}
	if got := mustRun(t, "doctor", "codex"); strings.Contains(got, "claude-code") || !strings.Contains(got, "DB_PASSWORD=[REDACTED]") {
		t.Errorf("Codex only: %s", got)
	}
	if read(t, settings) != before {
		t.Error("doctor changed Codex settings")
	}
	mustRun(t, "install", "claude-code")
	if got := mustRun(t, "doctor"); strings.Count(got, "sample redaction passed") != 2 {
		t.Errorf("both agents: %s", got)
	}
	t.Setenv(projectName, "private-text")
	out.Reset()
	if code := run([]string{"doctor"}, nil, &out, &out); code != 1 || !strings.Contains(out.String(), projectName) || strings.Contains(out.String(), "private-text") {
		t.Errorf("inherited project directory: exit %d, %s", code, &out)
	}
	mustRun(t, "doctor", "codex")
	mustRun(t, "uninstall", "claude-code")
	if code := run([]string{"doctor", "claude-code"}, nil, &out, &out); code != 1 {
		t.Errorf("after uninstall: exit %d", code)
	}
}

func TestDoctorProblems(t *testing.T) {
	for _, tc := range []struct{ old, replacement, want string }{
		{"{", `{"disableAllHooks":true,`, "disableAllHooks"},
		{"{", `{"private-text":`, "cannot read or parse"},
		{hookMatcher, "Edit", "matcher"},
		{`"type": "command"`, `"type": "command", "async": true`, "synchronously"},
		{`"type": "command"`, `"type": "other"`, "matcher"},
		{prefixName, "private-text", prefixName},
		{`"env": {`, `"env": {"CLAUDE_PROJECT_DIR":"private-text",`, projectName},
		{"PostToolUse", "OtherEvent", "missing"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			dir := claudeDir(t, "")
			mustRun(t, "install", "claude-code")
			path := filepath.Join(dir, "settings.json")
			before := strings.Replace(read(t, path), tc.old, tc.replacement, 1)
			if err := os.WriteFile(path, []byte(before), 0600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if code := run([]string{"doctor", "claude-code"}, nil, &out, &out); code != 1 || !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "private-text") {
				t.Errorf("exit %d, %q", code, out.String())
			}
			if read(t, path) != before {
				t.Error("settings changed")
			}
		})
	}
}

func TestDoctorMovedExecutable(t *testing.T) {
	t.Setenv(projectName, "")
	dir := claudeDir(t, "")
	mustRun(t, "install", "claude-code")
	path := filepath.Join(dir, "hooks.json")
	for _, old := range []string{"redact", "custom-name"} {
		var settings object
		if err := settings.add("", agents["codex"].hookCommand(filepath.Join(dir, old))); err != nil {
			t.Fatal(err)
		}
		raw, err := settings.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if code := run([]string{"doctor"}, nil, &out, &out); code != 1 || !strings.Contains(out.String(), "executable path") {
			t.Fatalf("exit %d, %s", code, &out)
		}
	}
}

func TestDoctorWrapper(t *testing.T) {
	dir := claudeDir(t, "")
	mustRun(t, "install", "claude-code")
	mustRun(t, "install", "codex")
	script := filepath.Join(dir, "redact-shell")
	if err := os.Chmod(script, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run([]string{"doctor"}, nil, &out, &out); code != 1 || !strings.Contains(out.String(), "non-executable") {
		t.Fatalf("bad wrapper with valid Codex setup: exit %d, %s", code, &out)
	}
	if err := os.WriteFile(script, []byte(passThrough), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(script, 0700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"doctor", "claude-code"}, nil, &out, &out); code != 1 || !strings.Contains(out.String(), "differs") {
		t.Errorf("stale wrapper: exit %d, %s", code, &out)
	}
}
