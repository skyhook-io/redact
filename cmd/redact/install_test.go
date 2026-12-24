package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestHook(t *testing.T) {
	const event = `{"hook_event_name":"PostToolUse","tool_name":"x","tool_response":`
	replaced := func(v string) string {
		return `{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":` + v + "}}\n"
	}
	for _, tc := range []struct{ name, in, want string }{
		{"nothing to hide", event + `{"stdout":"LEVEL=debug","stderr":""}}`, ""},
		{"no result", `{"hook_event_name":"PostToolUse"}`, ""},
		{"shell", event + `{"interrupted":false,"isImage":false,"stderr":"","stdout":"DB_PASSWORD=hunter2"}}`,
			replaced(`{"interrupted":false,"isImage":false,"stderr":"","stdout":"DB_PASSWORD=[REDACTED]"}`)},
		{"MCP", event + `[{"type":"text","text":"DB_PASSWORD=hunter2"},{"type":"image","data":"iVBORw0KGgo=","mimeType":"image/png"}]}`,
			replaced(`[{"text":"DB_PASSWORD=[REDACTED]","type":"text"},{"data":"iVBORw0KGgo=","mimeType":"image/png","type":"image"}]`)},
		{"MCP with JSON in the text", event + `[{"type":"text","text":"{\"user\":\"app\",\"password\":\"hunter2\"}"}]}`,
			replaced(`[{"text":"{\"password\":\"[REDACTED]\",\"user\":\"app\"}","type":"text"}]`)},
		{"Codex", `{"hook_event_name":"PostToolUse","tool_response":"DB_PASSWORD=hunter2\n"}`,
			`{"decision":"block","reason":"[redact hid secrets in this result. That alone does not mean that the call failed. An exit code is not shown.]\nDB_PASSWORD=[REDACTED]\n"}` + "\n"},
		{"Codex, MCP", `{"hook_event_name":"PostToolUse","tool_response":{"content":[{"type":"text","text":"DB_PASSWORD=hunter2"}]}}`,
			`{"decision":"block","reason":"[redact hid secrets in this result. That alone does not mean that the call failed. An exit code is not shown.]\n{\"content\":[{\"text\":\"DB_PASSWORD=[REDACTED]\",\"type\":\"text\"}]}"}` + "\n"},
		{"Codex, private part", `{"hook_event_name":"PostToolUse","tool_response":{"content":[{"type":"text","text":"password=hunter2","_meta":{"note":"b"}},{"type":"resource","resource":{"uri":"file:///x","_meta":{"note":"c"}}}],"_meta":{"note":"a"}}}`,
			`{"decision":"block","reason":"[redact hid secrets in this result. That alone does not mean that the call failed. An exit code is not shown.]\n{\"content\":[{\"text\":\"password=[REDACTED]\",\"type\":\"text\"},{\"resource\":{\"uri\":\"file:///x\"},\"type\":\"resource\"}]}"}` + "\n"},
		{"Codex, secret only in the private part", `{"hook_event_name":"PostToolUse","tool_response":{"content":[{"type":"text","text":"fine"}],"_meta":{"password":"hunter2"}}}`, ""},
		{"Codex, only a part", `{"hook_event_name":"PostToolUse","tool_response":"Warning: truncated output (original token count: 30000)\nrow 1…9 tokens truncated…  db: aHVudGVyMg=="}`,
			`{"decision":"block","reason":"` + cutNote + `"}` + "\n"},
		{"Codex, two forms of a result", `{"hook_event_name":"PostToolUse","tool_response":{"content":[{"type":"text","text":"password=hunter2"}],"structuredContent":{"message":"ok"}}}`,
			`{"decision":"block","reason":"[redact hid secrets in this result. That alone does not mean that the call failed. An exit code is not shown.]\n{\"content\":[{\"text\":\"password=[REDACTED]\",\"type\":\"text\"}],\"structuredContent\":{\"message\":\"ok\"}}"}` + "\n"},
		{"Codex, nothing to hide", `{"hook_event_name":"PostToolUse","tool_response":"fine"}`, ""},
		{"MCP as a string", event + `"DB_PASSWORD=hunter2"}`, replaced(`"DB_PASSWORD=[REDACTED]"`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			args := []string{"hook"}
			if strings.HasPrefix(tc.name, "Codex") {
				args = append(args, "codex")
			}
			if code := run(args, strings.NewReader(tc.in), &out, &errOut); code != 0 || errOut.Len() > 0 {
				t.Fatalf("exit %d: %s", code, errOut.String())
			}
			if out.String() != tc.want {
				t.Errorf("got  %q\nwant %q", out.String(), tc.want)
			}
		})
	}
}

// A result that can't be checked is hidden, not let through.
func TestHookHidesWhatItCannotCheck(t *testing.T) {
	deep := func(n int) string {
		return strings.Repeat("[", n) + `"DB_PASSWORD=hunter2"` + strings.Repeat("]", n)
	}
	for _, response := range []string{deep(1500), deep(11000), `{"a":1,"a":2,"password":"hunter2"}`, `"DB_PASSWORD=hunter2`} {
		for _, args := range [][]string{{"hook"}, {"hook", "codex"}} {
			var out, errOut bytes.Buffer
			code := run(args, strings.NewReader(`{"hook_event_name":"PostToolUse","tool_response":`+response+`}`), &out, &errOut)
			if code != 0 || !strings.Contains(out.String(), "this result is hidden") || strings.Contains(out.String()+errOut.String(), "hunter2") {
				t.Errorf("exit %d, %q, %q", code, out.String(), errOut.String())
			}
		}
	}
}

func TestHookRefusesOtherEvents(t *testing.T) {
	in := `{"hook_event_name":"PostToolUseFailure","error":"DB_PASSWORD=hunter2"}`
	var out, errOut bytes.Buffer
	if code := run([]string{"hook"}, strings.NewReader(in), &out, &errOut); code != 1 || out.Len() > 0 || strings.Contains(errOut.String(), "hunter2") {
		t.Errorf("exit %d, %q, %q", code, out.String(), errOut.String())
	}
}

func claudeDir(t *testing.T, settings string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("there is no installation for it")
	}
	dir := filepath.Join(t.TempDir(), "it's here")
	t.Setenv("CLAUDE_CONFIG_DIR", dir)
	t.Setenv("CODEX_HOME", dir)
	t.Setenv(projectName, "")
	if settings != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(settings), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if real, err := filepath.EvalSymlinks(filepath.Dir(dir)); err == nil {
		dir = filepath.Join(real, filepath.Base(dir))
	}
	return dir
}

func mustRun(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := run(args, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("%q: exit %d: %s", args, code, errOut.String())
	}
	return out.String()
}

func TestInstall(t *testing.T) {
	for name, settings := range map[string]string{
		"no settings": "",
		"own settings": `{
  "zeta": 1.50,
  "env": {
    "B": "<&>",
    "A": "2"
  },
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit",
        "hooks": [
          {
            "type": "command",
            "command": "gofmt"
          }
        ]
      }
    ],
    "Stop": []
  },
  "alpha": null
}
`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := claudeDir(t, settings)
			path := filepath.Join(dir, "settings.json")
			mustRun(t, "install", "claude-code")
			first := read(t, path)
			mustRun(t, "install", "claude-code")
			if again := read(t, path); again != first {
				t.Errorf("installing twice changes it:\n%s\n%s", first, again)
			}
			var got struct {
				Env   map[string]string
				Hooks struct {
					PostToolUse []struct {
						Matcher string
						Hooks   []struct{ Type, Command string }
					}
				}
			}
			if err := json.Unmarshal([]byte(first), &got); err != nil {
				t.Fatal(err)
			}
			if got.Env[prefixName] != filepath.Join(dir, "redact-shell") {
				t.Errorf("prefix: %q", got.Env[prefixName])
			}
			last := got.Hooks.PostToolUse[len(got.Hooks.PostToolUse)-1]
			if last.Matcher != hookMatcher || !strings.HasSuffix(last.Hooks[0].Command, " hook") {
				t.Errorf("hook: %+v", last)
			}
			if settings != "" && !strings.Contains(first, "\"zeta\": 1.50,\n  \"env\": {\n    \"B\": \"<&>\",\n    \"A\": \"2\",") {
				t.Errorf("order or values changed:\n%s", first)
			}

			mustRun(t, "uninstall", "claude-code")
			want := settings
			if want == "" {
				want = "{}\n"
			}
			if back := read(t, path); back != want {
				t.Errorf("after uninstalling:\n%s", back)
			}
			// A session that is still open runs its commands as they are.
			script := filepath.Join(dir, "redact-shell")
			cmd := program(t, "")
			cmd.Path, cmd.Args = script, []string{script, "echo DB_PASSWORD=hunter2; exit 4"}
			if out, _ := cmd.Output(); string(out) != "DB_PASSWORD=hunter2\n" || cmd.ProcessState.ExitCode() != 4 {
				t.Errorf("after uninstalling, the script: %q, exit %d", out, cmd.ProcessState.ExitCode())
			}
			if msg := mustRun(t, "uninstall", "claude-code"); !strings.HasPrefix(msg, "Nothing") || !strings.Contains(msg, script) {
				t.Errorf("uninstalling twice says %q", msg)
			}
			mustRun(t, "install", "claude-code")
			if !strings.Contains(read(t, script), " -c \"$1\"") || strings.Contains(read(t, script), passThroughMark) {
				t.Errorf("installing again: %s", read(t, script))
			}
			mustRun(t, "uninstall", "claude-code")
		})
	}
}

func TestInstallRefuses(t *testing.T) {
	for _, settings := range []string{
		`{"env": {"CLAUDE_CODE_SHELL_PREFIX": "/my/logger"}}`,
		`{"env": 1}`, `{"hooks": []}`, `{"hooks": {"PostToolUse": {}}}`, `[]`, `{"a": 1, // a comment
}`,
		`{"disableAllHooks": true}`, `{"env": {"CLAUDE_PROJECT_DIR": "/x"}}`, `{"env": {"A": "1"}, "env": {"B": "2"}}`,
	} {
		dir := claudeDir(t, settings)
		var out, errOut bytes.Buffer
		if code := run([]string{"install", "claude-code"}, nil, &out, &errOut); code != 1 || out.Len() > 0 {
			t.Errorf("%s: exit %d, %q", settings, code, out.String())
		}
		if got := read(t, filepath.Join(dir, "settings.json")); got != settings {
			t.Errorf("%s became %s", settings, got)
		}
		if _, err := os.Stat(filepath.Join(dir, "redact-shell")); err == nil {
			t.Errorf("%s: the script was written", settings)
		}
	}
}

func TestInstallKeepsLinksAndPermissions(t *testing.T) {
	dir := claudeDir(t, `{}`)
	real := filepath.Join(t.TempDir(), "dotfiles.json")
	link := filepath.Join(dir, "settings.json")
	if err := os.Rename(link, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	mustRun(t, "install", "claude-code")
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link is gone: %v", err)
	}
	if st, err := os.Stat(real); err != nil || st.Mode().Perm() != 0o640 || !strings.Contains(read(t, real), prefixName) {
		t.Errorf("%v, %v", st, err)
	}
}

// The script redacts commands, and leaves hooks and MCP servers alone.
func TestWrapper(t *testing.T) {
	dir := claudeDir(t, "")
	mustRun(t, "install", "claude-code")
	script := filepath.Join(dir, "redact-shell")
	for _, tc := range []struct {
		project, want string
	}{
		{"", "DB_PASSWORD=[REDACTED]\n"},
		{"/a/project", "DB_PASSWORD=hunter2\n"},
	} {
		cmd := program(t, "")
		cmd.Path, cmd.Args = script, []string{script, "echo DB_PASSWORD=hunter2; exit 4"}
		cmd.Env = append(cmd.Env, "CLAUDE_PROJECT_DIR="+tc.project)
		out, _ := cmd.Output()
		if string(out) != tc.want || cmd.ProcessState.ExitCode() != 4 {
			t.Errorf("project %q: %q, exit %d", tc.project, out, cmd.ProcessState.ExitCode())
		}
	}
	b := strings.ReplaceAll(read(t, script), "-x '", "-x '/gone")
	if err := os.WriteFile(script, []byte(b), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := program(t, "")
	cmd.Path, cmd.Args = script, []string{script, "echo ran"}
	out, err := cmd.CombinedOutput()
	if err == nil || strings.Contains(string(out), "ran\n") || !strings.Contains(string(out), "no longer at") {
		t.Errorf("without the program: %v, %s", err, out)
	}
}

// What somebody else put there stays.
func TestInstallLeavesOtherFilesAlone(t *testing.T) {
	const own = "#!/bin/sh\necho mine\n"
	for _, link := range []bool{false, true} {
		dir := claudeDir(t, `{"hooks":{"PostToolUse":[{"matcher":"Bash|mcp__.*","hooks":[{"type":"command","command":"/opt/bin/redact-audit hook"}]}]}}`)
		settings := read(t, filepath.Join(dir, "settings.json"))
		settings = `{"env":{"CLAUDE_CODE_SHELL_PREFIX":"` + filepath.Join(dir, "redact-shell") + `"},` + settings[1:]
		if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(settings), 0o600); err != nil {
			t.Fatal(err)
		}
		script, real := filepath.Join(dir, "redact-shell"), filepath.Join(dir, "redact-shell")
		if link {
			real = filepath.Join(dir, "mine")
			if err := os.Symlink(real, script); err != nil {
				t.Skip(err)
			}
		}
		if err := os.WriteFile(real, []byte(own), 0o700); err != nil {
			t.Fatal(err)
		}
		before := read(t, filepath.Join(dir, "settings.json"))
		var out, errOut bytes.Buffer
		if code := run([]string{"install", "claude-code"}, nil, &out, &errOut); code != 1 {
			t.Errorf("exit %d, %q", code, out.String())
		}
		if msg := mustRun(t, "uninstall", "claude-code"); !strings.HasPrefix(msg, "Nothing") {
			t.Errorf("uninstall says %q", msg)
		}
		if read(t, script) != own || read(t, filepath.Join(dir, "settings.json")) != before {
			t.Errorf("link %v: something changed", link)
		}
	}
}

func TestInstallWhileSettingsChange(t *testing.T) {
	path := filepath.Join(claudeDir(t, `{"a":1}`), "settings.json")
	o, before, err := readSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"a":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := o.write(path, before); err == nil || read(t, path) != `{"a":2}` {
		t.Errorf("%v, %s", err, read(t, path))
	}
}

func TestInstallThroughALink(t *testing.T) {
	dir := claudeDir(t, "{}")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", link)
	mustRun(t, "install", "claude-code")
	t.Setenv("CLAUDE_CONFIG_DIR", dir)
	mustRun(t, "uninstall", "claude-code")
	if got := read(t, filepath.Join(dir, "settings.json")); got != "{}\n" {
		t.Errorf("left over: %s", got)
	}
}

func TestInstallCodex(t *testing.T) {
	dir := claudeDir(t, "")
	mustRun(t, "install", "codex")
	got := read(t, filepath.Join(dir, "hooks.json"))
	if !strings.Contains(got, "\"PostToolUse\"") || !strings.Contains(got, "/redact.test' hook codex\"") || strings.Contains(got, prefixName) {
		t.Errorf("%s", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "redact-shell")); err == nil {
		t.Error("Codex needs no script")
	}
	mustRun(t, "uninstall", "codex")
	if got := read(t, filepath.Join(dir, "hooks.json")); got != "{}\n" {
		t.Errorf("left over: %s", got)
	}
}

func TestInstallWithADeadLink(t *testing.T) {
	path := filepath.Join(claudeDir(t, "{}"), "settings.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", path); err != nil {
		t.Skip(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"install", "claude-code"}, nil, &out, &errOut); code != 1 {
		t.Errorf("exit %d, %q", code, out.String())
	}
	if to, err := os.Readlink(path); err != nil || to != "missing" {
		t.Errorf("the link is now %q, %v", to, err)
	}
}

func TestUninstallAfterAMove(t *testing.T) {
	dir := claudeDir(t, "{}")
	mustRun(t, "install", "claude-code")
	moved := dir + "-moved"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", moved)
	mustRun(t, "uninstall", "claude-code")
	if got := read(t, filepath.Join(moved, "settings.json")); got != "{}\n" {
		t.Errorf("left over: %s", got)
	}
}

func TestUninstallWithoutTheScriptItself(t *testing.T) {
	dir := claudeDir(t, "{}")
	mustRun(t, "install", "claude-code")
	script := filepath.Join(dir, "redact-shell")
	if err := os.Remove(script); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "gone"), script); err != nil {
		t.Skip(err)
	}
	mustRun(t, "uninstall", "claude-code")
	if got := read(t, filepath.Join(dir, "settings.json")); got != "{}\n" {
		t.Errorf("left over: %s", got)
	}
}

func TestUninstallLeavesAnotherHook(t *testing.T) {
	dir := claudeDir(t, "{}")
	mustRun(t, "install", "codex")
	path := filepath.Join(dir, "hooks.json")
	const other = `{"type":"command","command":"other","timeout":5}`
	b := regexp.MustCompile(`(?s)("hooks": \[\s*\{[^{}]*\})(\s*\])`).ReplaceAllString(read(t, path), "$1, "+other+"$2")
	if !strings.Contains(b, other) {
		t.Fatalf("not added: %s", b)
	}
	if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "install", "codex")
	if got := read(t, path); strings.Count(got, "hook codex") != 1 {
		t.Errorf("installed twice: %s", got)
	}
	mustRun(t, "uninstall", "codex")
	if got := read(t, path); strings.Contains(got, "hook codex") || !strings.Contains(got, `"other"`) {
		t.Errorf("left over: %s", got)
	}
}

func TestUninstallLeavesAnotherPrefix(t *testing.T) {
	const own = `{"env":{"CLAUDE_CODE_SHELL_PREFIX":"/gone/redact-shell"}}`
	dir := claudeDir(t, own)
	if msg := mustRun(t, "uninstall", "claude-code"); !strings.HasPrefix(msg, "Nothing") {
		t.Errorf("it says %q", msg)
	}
	if got := read(t, filepath.Join(dir, "settings.json")); got != own {
		t.Errorf("now %s", got)
	}
}

func TestGoRun(t *testing.T) {
	for path, want := range map[string]bool{
		"/tmp/go-build169908664/b001/exe/redact": true,
		"/home/a/.cache/go-build/4d/4d8778a602c1767a4c5167a2dc877a6ed2d42a226db66153b0c68645243d7730-d/redact": true,
		"/home/a/go/bin/redact": false,
	} {
		if got := goRun.MatchString(path); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
}

func TestIsOurHook(t *testing.T) {
	for command, want := range map[string]bool{
		"'/old/bin/redact' hook":                 true,
		"'/opt/bin/redact-audit' hook":           false,
		"./audit && /opt/custom/redact hook":     false,
		"'./audit' && '/opt/custom/redact' hook": false,
		"redact hook":                            false,
	} {
		if got := isOurHook(command, "'/new/redact' hook"); got != want {
			t.Errorf("%s: %v", command, got)
		}
	}
}

// As when a dotfiles manager has moved only the script.
func TestScriptThatBecameALink(t *testing.T) {
	dir := claudeDir(t, "{}")
	mustRun(t, "install", "claude-code")
	script, moved := filepath.Join(dir, "redact-shell"), filepath.Join(dir, "moved")
	if err := os.Rename(script, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, script); err != nil {
		t.Skip(err)
	}
	mustRun(t, "install", "claude-code") // an update
	if _, err := os.Readlink(script); err != nil {
		t.Error(err)
	}
	mustRun(t, "uninstall", "claude-code")
	if got := read(t, filepath.Join(dir, "settings.json")); got != "{}\n" {
		t.Errorf("left over: %s", got)
	}
}

// As when the directory has been moved to a dotfiles repository, with a link
// where it was.
func TestUninstallAfterAMoveWithALink(t *testing.T) {
	dir := claudeDir(t, "{}")
	mustRun(t, "install", "claude-code")
	if err := os.Rename(dir, dir+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir+"-moved", dir); err != nil {
		t.Skip(err)
	}
	mustRun(t, "uninstall", "claude-code")
	if got := read(t, filepath.Join(dir, "settings.json")); got != "{}\n" {
		t.Errorf("left over: %s", got)
	}
}
