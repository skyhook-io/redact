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

func TestMissingPromptBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("installation requires a POSIX shell")
	}
	hook := agents["codex"].hookCommand(filepath.Join(t.TempDir(), "missing redact"))
	cmd := exec.Command("sh", "-c", promptCommand(hook))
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
				if tc.label == "log" && !strings.Contains(response.Reason, "line 2") {
					t.Fatalf("wrong location: %q", response.Reason)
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

func TestCustomPromptRules(t *testing.T) {
	for _, tc := range []struct{ rules, prompt, want string }{
		{exampleRules, "internal_ref=one", "line 1"},
		{exampleRules, `log\nacme_example`, "line 2"},
		{exampleRules, "internal_ref=[REDACTED]", ""},
		{`{"patterns":{"oops":"private["}}`, "hello", "redact doctor"},
	} {
		path := rulesFile(t, tc.rules)
		for _, agent := range []string{"claude-code", "codex"} {
			in := `{"hook_event_name":"UserPromptSubmit","prompt":"` + tc.prompt + `"}`
			var out, stderr bytes.Buffer
			code := run([]string{"hook", agent, "--prompts"}, strings.NewReader(in), &out, &stderr)
			s := out.String()
			if code != 0 || stderr.Len() > 0 || strings.Contains(s, path) || strings.Contains(s, "private") || strings.Contains(s, tc.prompt) {
				t.Fatalf("%s: exit %d, stdout %q, stderr %q", agent, code, s, &stderr)
			}
			if tc.want == "" && s != "" || tc.want != "" && (!strings.Contains(s, `"decision":"block"`) || !strings.Contains(s, tc.want)) {
				t.Errorf("%s: expected %q, got %q", agent, tc.want, s)
			}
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

func TestPromptSettingsSurviveUpgrade(t *testing.T) {
	for name, a := range agents {
		t.Run(name, func(t *testing.T) {
			dir := claudeDir(t, "{}")
			path := filepath.Join(dir, a.file)
			mustRun(t, "install", "--prompts", name)
			custom := strings.ReplaceAll(read(t, path), `"type": "command"`, `"type": "command", "timeout": 17, "async": true`)
			custom = strings.Replace(custom, `"onFailure": "block"`, `"onFailure": "continue"`, 1)
			if err := os.WriteFile(path, []byte(custom), 0600); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"install", name}, {"install", name, "--prompts"}} {
				mustRun(t, args...)
				got := read(t, path)
				if strings.Count(got, `"timeout": 17`) != 2 || strings.Contains(got, `"async"`) ||
					!strings.Contains(got, `"onFailure": "block"`) {
					t.Fatalf("reinstall lost custom options or kept unsafe policy: %s", got)
				}
				mustRun(t, "doctor", name)
			}
			mustRun(t, "uninstall", name, "--prompts")
			if got := read(t, path); strings.Contains(got, promptEvent) || !strings.Contains(got, `"timeout": 17`) {
				t.Fatalf("prompt-only uninstall: %s", got)
			}
			want := map[string]string{"claude-code": "--prompts=redact", "codex": "--prompts=block"}[name]
			if got := mustRun(t, "doctor", name); !strings.Contains(got, "Prompt protection off") || !strings.Contains(got, want) {
				t.Fatalf("tool hooks should still work: %s", got)
			}
		})
	}
}

func TestInstallPromptChoice(t *testing.T) {
	was := isTerminal
	t.Cleanup(func() { isTerminal = was })
	isTerminal = func(any) bool { return true }

	for _, tc := range []struct{ name, answer, mode string }{
		{"claude-code", "\n", "redact"}, {"claude-code", "1\n", "redact"}, {"claude-code", "2\n", "block"}, {"claude-code", "3\n", "off"},
		{"claude-code", " ReDact \n", "redact"}, {"claude-code", "oops\n block\n", "block"},
		{"codex", "\n", "block"}, {"codex", "1\n", "block"}, {"codex", "2\n", "off"}, {"codex", "redact\n Off \n", "off"},
	} {
		t.Run(tc.name+"/"+strings.TrimSpace(tc.answer), func(t *testing.T) {
			dir := claudeDir(t, "{}")
			path := filepath.Join(dir, agents[tc.name].file)
			var out, stderr bytes.Buffer
			if code := run([]string{"install", tc.name}, strings.NewReader(tc.answer), &out, &stderr); code != 0 {
				t.Fatalf("install failed: %s", &stderr)
			}
			summary := out.String()
			status := map[string]string{"redact": "Remaining matches", "block": "Edit and resubmit", "off": "Prompt protection is off"}[tc.mode]
			for _, item := range []string{"[1]", "Shell output", "MCP results", "Prompts", "Direct file reads", "attachments", "tool arguments", status} {
				if !strings.Contains(summary, item) {
					t.Errorf("missing %q in %s", item, summary)
				}
			}
			if strings.Contains(summary, "Mask and continue") != (tc.name == "claude-code") {
				t.Errorf("wrong menu: %s", summary)
			}
			if tc.name == "codex" && (!strings.Contains(summary, "/hooks") || !strings.Contains(summary, "Live output") || strings.Contains(summary, "UserPromptSubmit") != (tc.mode == "block")) {
				t.Errorf("incorrect Codex guidance: %s", summary)
			}
			before := read(t, path)
			if strings.Contains(before, promptEvent) != (tc.mode != "off") {
				t.Fatalf("incorrect settings: %s", before)
			}
			if got := mustRun(t, "install", tc.name); strings.Contains(got, "[1]") || read(t, path) != before || !strings.Contains(got, status) {
				t.Errorf("reinstall should keep the choice: %s", got)
			}
		})
	}
}

func TestModLifecycle(t *testing.T) {
	const other = `{"hooks":{"UserPromptSubmit":[{"hooks":[{"type":"command","command":"other-hook"}]}]}}`
	dir := claudeDir(t, other)
	path := filepath.Join(dir, "settings.json")
	plugin := modPath(path)
	self, err := stablePath()
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"install", "claude-code", "--prompts=block"},
		{"install", "claude-code", "--prompts=off"},
		{"uninstall", "claude-code", "--prompts"},
		{"uninstall", "claude-code"},
	} {
		mustRun(t, "install", "claude-code", "--prompts=redact")
		if got := read(t, filepath.Join(plugin, sourceFile)); !strings.Contains(got, self) || strings.Contains(got, `["redact", "-"]`) {
			t.Fatal("mod is not pinned to the installer")
		}
		if got := mustRun(t, "doctor", "claude-code"); !strings.Contains(got, "Prompt masking") {
			t.Fatal(got)
		}
		mustRun(t, args...)
		if _, err := os.Stat(plugin); !os.IsNotExist(err) {
			t.Fatalf("mod remained after %s", args)
		}
		got := read(t, path)
		if strings.Contains(got, "--prompts") != (args[len(args)-1] == "--prompts=block") || strings.Count(got, "other-hook") != 1 || strings.Contains(got, "PostToolUse") != (len(args) == 3) {
			t.Fatalf("%v: %s", args, got)
		}
	}
}

func TestDoctorMod(t *testing.T) {
	dir := claudeDir(t, "{}")
	path := filepath.Join(dir, "settings.json")
	mustRun(t, "install", "claude-code", "--prompts=redact")
	original := read(t, path)
	for _, tc := range []struct{ settings, problem string }{
		{strings.Replace(original, "{", `{"enabledPlugins":{"redact-prompts@skills-dir":false},`, 1), "disabled"},
		{strings.Replace(original, promptEvent, "unrelated", 1), "submission hook missing"},
	} {
		if err := os.WriteFile(path, []byte(tc.settings), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if doctor([]string{"claude-code"}, &out) == nil || !strings.Contains(out.String(), tc.problem) {
			t.Fatalf("missed %s: %s", tc.problem, &out)
		}
	}
	mustRun(t, "install", "claude-code")
	mustRun(t, "doctor", "claude-code")
	extra := filepath.Join(modPath(path), "notes.txt")
	if err := os.WriteFile(extra, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "uninstall", "claude-code")
	if read(t, extra) != "keep" {
		t.Fatal("uninstall changed unrelated files")
	}
}

func TestModUpgradeAndRemoval(t *testing.T) {
	dir := claudeDir(t, "{}")
	path := filepath.Join(dir, "settings.json")
	plugin := modPath(path)
	mustRun(t, "install", "claude-code", "--prompts=redact")
	for _, name := range []string{manifestFile, hooksFile} {
		if err := os.WriteFile(filepath.Join(plugin, name), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if doctor([]string{"claude-code"}, io.Discard) == nil {
		t.Fatal("missed outdated plugin")
	}
	mustRun(t, "install", "claude-code")
	mustRun(t, "doctor", "claude-code")
	if err := os.WriteFile(path, []byte(`{"hooks":{"PostToolUse":false}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if uninstall("claude-code", false, io.Discard) == nil {
		t.Fatal("accepted invalid tool hooks")
	}
	if _, err := os.Stat(filepath.Join(plugin, manifestFile)); err != nil {
		t.Fatal("removed plugin before validating settings")
	}
	const unrelated = `{"custom":true}`
	if err := os.WriteFile(path, []byte(unrelated), 0600); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "uninstall", "claude-code")
	if got := read(t, path); got != unrelated {
		t.Fatal("rewrote unrelated settings")
	}
	if _, err := os.Stat(plugin); !os.IsNotExist(err) {
		t.Fatal("did not remove standalone mod")
	}
}

func TestModConflict(t *testing.T) {
	for _, kind := range []string{"directory", "symlink", "linked file", "disabled"} {
		t.Run(kind, func(t *testing.T) {
			initial := "{}"
			if kind == "disabled" {
				initial = `{"enabledPlugins":{"redact-prompts@skills-dir":false}}`
			}
			dir := claudeDir(t, initial)
			path := filepath.Join(dir, "settings.json")
			plugin := modPath(path)
			if err := os.MkdirAll(filepath.Dir(plugin), 0700); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "directory":
				if err := os.Mkdir(plugin, 0700); err != nil {
					t.Fatal(err)
				}
			case "linked file":
				for _, sub := range []string{"hooks", ".claude-plugin"} {
					if err := os.MkdirAll(filepath.Join(plugin, sub), 0700); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(path, filepath.Join(plugin, sourceFile)); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(t.TempDir(), plugin); err != nil {
					t.Fatal(err)
				}
			}
			var out bytes.Buffer
			if run([]string{"install", "claude-code", "--prompts=redact"}, nil, &out, &out) == 0 || read(t, path) != initial {
				t.Fatalf("conflict: %s", &out)
			}
			mustRun(t, "install", "claude-code", "--prompts=block")
			mustRun(t, "uninstall", "claude-code")
			if kind != "disabled" {
				if _, err := os.Lstat(plugin); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestInstallWithoutQuestion(t *testing.T) {
	was := isTerminal
	t.Cleanup(func() { isTerminal = was })
	for _, redirect := range []string{"stdin", "stdout"} {
		dir := claudeDir(t, "{}")
		in := strings.NewReader("yes\n")
		var out, stderr bytes.Buffer
		isTerminal = func(v any) bool {
			if redirect == "stdin" {
				return v != in
			}
			return v != &out
		}
		if code := run([]string{"install", "codex"}, in, &out, &stderr); code != 0 || in.Len() != 4 ||
			strings.Contains(out.String(), "[1]") || strings.Contains(read(t, filepath.Join(dir, "hooks.json")), promptEvent) {
			t.Errorf("redirected %s: exit %d, %s %s", redirect, code, &out, &stderr)
		}
	}
	isTerminal = func(any) bool { return true }
	for _, first := range []string{"--prompts", "--no-prompts"} {
		dir := claudeDir(t, "{}")
		for _, option := range []string{first, "--prompts", "--no-prompts"} {
			got := mustRun(t, "install", option, "claude-code")
			if strings.Contains(got, "[1]") || strings.Contains(read(t, filepath.Join(dir, "settings.json")), promptEvent) != (option == "--prompts") {
				t.Fatalf("install %s: %s", option, got)
			}
		}
	}
}

func TestInstallFormatting(t *testing.T) {
	was := isTerminal
	t.Cleanup(func() { isTerminal = was })
	for _, tc := range []struct {
		name, term, noColor string
		terminal, color     bool
	}{
		{"terminal", "xterm-256color", "", true, true},
		{"no color", "xterm-256color", "1", true, false},
		{"basic terminal", "dumb", "", true, false},
		{"redirected", "xterm-256color", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claudeDir(t, "{}")
			t.Setenv("TERM", tc.term)
			t.Setenv("NO_COLOR", tc.noColor)
			var out, stderr bytes.Buffer
			isTerminal = func(v any) bool { return tc.terminal || v != &out }
			if code := run([]string{"install", "claude-code"}, strings.NewReader("\n"), &out, &stderr); code != 0 {
				t.Fatalf("exit %d: %s", code, &stderr)
			}
			got := out.String()
			if strings.Contains(got, "[1]") != tc.terminal || strings.Contains(got, "\x1b[") != tc.color {
				t.Fatalf("unexpected formatting: %q", out.String())
			}
			if tc.terminal && (!strings.Contains(got, "Included") || !strings.Contains(got, "Block") ||
				!strings.Contains(got, "How should Redact handle secrets in your prompts?")) {
				t.Fatalf("missing prompt layout: %q", got)
			}
			if tc.color && !strings.Contains(got, "[1]\x1b[0m ") {
				t.Fatal("reset terminal style before reading the answer")
			}
		})
	}
}

func TestInstallPromptCancelled(t *testing.T) {
	was := isTerminal
	t.Cleanup(func() { isTerminal = was })
	isTerminal = func(any) bool { return true }
	dir := claudeDir(t, "{}")
	for _, args := range [][]string{
		{"install", "claude-code"},
		{"install", "claude-code", "--prompts", "--no-prompts"},
		{"uninstall", "claude-code", "--no-prompts"},
		{"install", "claude-code", "--prompts="},
		{"install", "claude-code", "--prompts=redact", "--no-prompts"},
		{"install", "codex", "--prompts=redact"},
	} {
		var out, stderr bytes.Buffer
		if run(args, strings.NewReader(""), &out, &stderr) == 0 || read(t, filepath.Join(dir, "settings.json")) != "{}" {
			t.Fatalf("unexpected install for %v: %s %s", args, &out, &stderr)
		}
		if _, err := os.Stat(filepath.Join(dir, "redact-shell")); !os.IsNotExist(err) {
			t.Fatalf("unexpected wrapper: %v", err)
		}
	}
}
