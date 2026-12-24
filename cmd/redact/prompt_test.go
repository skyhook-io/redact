package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCodexMissingPromptBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("installation requires a POSIX shell")
	}
	hook := agents["codex"].hookCommand(filepath.Join(t.TempDir(), "missing redact"))
	cmd := exec.Command("sh", "-c", promptCommand(hook, true))
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"UserPromptSubmit","prompt":"DB_PASSWORD=hunter2"}`)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 2 ||
		!strings.Contains(stderr.String(), "Redact could not check") || strings.Contains(stderr.String(), "hunter2") {
		t.Fatalf("expected exit 2 with a safe reason, got %v, %q", err, stderr.String())
	}
}

func TestPromptHook(t *testing.T) {
	for _, name := range []string{"claude-code", "codex"} {
		for _, tc := range []struct {
			label, input string
			block        bool
		}{
			{"clean", `{"hook_event_name":"UserPromptSubmit","prompt":"what is DB_PASSWORD?","cwd":"password=hunter2"}`, false},
			{"empty", `{"hook_event_name":"UserPromptSubmit","prompt":""}`, false},
			{"automatic", `{"hook_event_name":"UserPromptSubmit","source":"system","prompt":"password=hunter2"}`, true},
			{"sanitized", `{"hook_event_name":"UserPromptSubmit","prompt":"DB_PASSWORD=[REDACTED]"}`, false},
			{"log", `{"hook_event_name":"UserPromptSubmit","prompt":"why?\nDB_PASSWORD=hunter2\n503"}`, true},
			{"url", `{"hook_event_name":"UserPromptSubmit","prompt":"db postgres://test:hunter2@localhost/test"}`, true},
			{"multiline", `{"hook_event_name":"UserPromptSubmit","prompt":"env:\n- name: DB_PASSWORD\n  value: hunter2"}`, true},
			{"invalid", `{"hook_event_name":"UserPromptSubmit","prompt":"hunter2`, true},
			{"invalid UTF-8", `{"hook_event_name":"UserPromptSubmit","prompt":"` + "\xff" + `"}`, true},
			{"wrong event", `{"hook_event_name":"PostToolUse","prompt":"clean"}`, true},
			{"missing", `{"hook_event_name":"UserPromptSubmit"}`, true},
			{"wrong type", `{"hook_event_name":"UserPromptSubmit","prompt":null}`, true},
			{"duplicate", `{"hook_event_name":"UserPromptSubmit","prompt":"hunter2","prompt":"hello"}`, true},
			{"trailing", `{"hook_event_name":"UserPromptSubmit","prompt":"clean"}{}`, true},
		} {
			t.Run(name+"/"+tc.label, func(t *testing.T) {
				var out, stderr bytes.Buffer
				code := run([]string{"hook", name, "--prompts"}, strings.NewReader(tc.input), &out, &stderr)
				if code != 0 || stderr.Len() > 0 || strings.Contains(out.String(), "hunter2") {
					t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), stderr.String())
				}
				if !tc.block {
					if out.Len() != 0 {
						t.Fatalf("clean prompt received output %q", out.String())
					}
					return
				}
				var response struct {
					Decision, Reason   string
					HookSpecificOutput *struct {
						HookEventName          string
						SuppressOriginalPrompt bool
					}
				}
				if json.Unmarshal(out.Bytes(), &response) != nil || response.Decision != "block" || response.Reason == "" {
					t.Fatalf("missing block response %q", out.String())
				}
				h := response.HookSpecificOutput
				if name == "codex" && h != nil || name == "claude-code" && (h == nil || !h.SuppressOriginalPrompt || h.HookEventName != promptEvent) {
					t.Fatalf("incorrect hook response %q", out.String())
				}
			})
		}
	}
}

func TestIncompletePrompt(t *testing.T) {
	const clean = `{"hook_event_name":"UserPromptSubmit","prompt":"hello"}`
	for _, tail := range []io.Reader{errReader{io.ErrUnexpectedEOF}, strings.NewReader(strings.Repeat(" ", 8<<20))} {
		var out bytes.Buffer
		if err := runPromptHook(false, io.MultiReader(strings.NewReader(clean), tail), &out); err != nil ||
			!strings.Contains(out.String(), `"decision":"block"`) {
			t.Fatalf("incomplete input: %v, %s", err, &out)
		}
	}
}

func TestPromptInstall(t *testing.T) {
	for name, a := range agents {
		t.Run(name, func(t *testing.T) {
			dir := claudeDir(t, "{}")
			path := filepath.Join(dir, a.file)
			const other = `{"hooks":{"UserPromptSubmit":[{"hooks":[{"type":"command","command":"other-hook"}]}]}}`
			if err := os.WriteFile(path, []byte(other), 0600); err != nil {
				t.Fatal(err)
			}
			mustRun(t, "install", name)
			if strings.Contains(read(t, path), "--prompts") {
				t.Fatal("prompt hook must be opt-in")
			}
			mustRun(t, "install", name, "--prompts")
			before := read(t, path)
			mustRun(t, "install", name, "--prompts")
			mustRun(t, "install", name)
			got := read(t, path)
			if got != before || strings.Count(got, "--prompts") != 1 || strings.Count(got, "other-hook") != 1 ||
				!strings.Contains(got, `"onFailure": "block"`) {
				t.Fatalf("unexpected settings on reinstall: %s", got)
			}
			if !strings.Contains(mustRun(t, "doctor", name), "Prompt blocking configured") {
				t.Fatal("doctor missed prompt hook")
			}
			changed := strings.Replace(got, `"onFailure": "block"`, `"onFailure": "continue"`, 1)
			if err := os.WriteFile(path, []byte(changed), 0600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if doctor([]string{name}, &out) == nil || !strings.Contains(out.String(), "block on failure") {
				t.Fatalf("doctor missed failure policy change: %s", &out)
			}
			mustRun(t, "uninstall", name)
			var compact bytes.Buffer
			if err := json.Compact(&compact, []byte(read(t, path))); err != nil || compact.String() != other {
				t.Fatalf("uninstall failed to restore other hooks: %s", compact.String())
			}
		})
	}
}
