package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/skyhook-io/redact/internal/engine"
)

// hookMatcher names the tools whose results go through the hook. The same
// names work in Claude Code and Codex.
const hookMatcher = "Bash|mcp__.*"

// Claude Code also gets CLAUDE_CODE_SHELL_PREFIX. It sends every shell command
// through wrapper, which hides secrets before Claude Code sees them, also in
// the output of a command that fails or runs in the background. The hook can't,
// as Claude Code doesn't let hooks change what a failed call returned.
const prefixName = "CLAUDE_CODE_SHELL_PREFIX"

// projectName is how wrapper tells a hook or an MCP server from a command.
const projectName = "CLAUDE_PROJECT_DIR"

// wrapperMark is how this program knows its own script.
const wrapperMark = "# Written by \"redact install claude-code\"."

// wrapper is the script that the prefix names. The prefix can't have arguments:
// Claude Code takes it for the path of a program when it starts an MCP server.
//
// Claude Code also runs hooks and MCP servers through it. Their output is a
// protocol, so it must not change. Only they have CLAUDE_PROJECT_DIR:
// https://code.claude.com/docs/en/mcp
const wrapper = `#!/bin/sh
` + wrapperMark + ` To remove it: redact uninstall claude-code
# Claude Code runs its shell commands through this, to hide the secrets in what they print.
if [ -n "$CLAUDE_PROJECT_DIR" ]; then # a hook or an MCP server
	command -v bash >/dev/null && exec bash -c -- "$1"
	exec sh -c -- "$1"
fi
if [ ! -x %[1]s ]; then
	printf '%%s\n' "redact is no longer at "%[1]s", so this command was not run. Install it again. To go without it, then run: redact uninstall claude-code" >&2
	exit 127
fi
exec %[1]s -c "$1"
`

// passThrough replaces wrapper on uninstall. Sessions that are open keep the
// prefix until they are restarted, and without a script there they couldn't run
// a command. It runs them as redact -c would, without hiding anything.
const passThrough = `#!/bin/sh
` + wrapperMark + `
` + passThroughMark + `
if [ -n "$CLAUDE_PROJECT_DIR" ]; then # a hook or an MCP server
	command -v bash >/dev/null && exec bash -c -- "$1"
	exec sh -c -- "$1"
fi
for s in "$CLAUDE_CODE_SHELL" "$SHELL"; do
	case "${s##*/}" in bash | zsh) command -v "$s" >/dev/null && exec "$s" -c -- "$1" ;; esac
done
for s in zsh bash; do
	command -v "$s" >/dev/null && exec "$s" -c -- "$1"
done
exec sh -c -- "$1"
`

const passThroughMark = "# redact uninstall claude-code left it to pass commands on unchanged, for sessions that were open. Once they are restarted, it can go."

// agent is a coding agent that this program can set up.
type agent struct {
	dirEnv, dir string // where its configuration is
	file        string // the one with its hooks
	wrapper     string // where the script goes, or ""
	hook        string // the arguments for the hook
	label       string // name shown during setup
}

var agents = map[string]agent{
	"claude-code": {
		dirEnv: "CLAUDE_CONFIG_DIR", dir: ".claude", file: "settings.json", wrapper: "redact-shell", hook: "hook",
		label: "Claude Code",
	},
	"codex": {
		dirEnv: "CODEX_HOME", dir: ".codex", file: "hooks.json", hook: "hook codex",
		label: "Codex",
	},
}

// paths returns the files to change. It follows links to the directory, so that
// they are the same however it is named, and can create it first.
func (a agent) paths(create bool) (settings, wrapper string, err error) {
	dir := os.Getenv(a.dirEnv)
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", "", err
		}
		dir = filepath.Join(home, a.dir)
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return "", "", err
	}
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", "", err
		}
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	if a.wrapper != "" {
		wrapper = filepath.Join(dir, a.wrapper)
	}
	return filepath.Join(dir, a.file), wrapper, nil
}

func install(name, choice string, in io.Reader, out io.Writer) error {
	if runtime.GOOS == "windows" {
		return errors.New("this doesn't work on Windows yet, only in WSL")
	}
	a := agents[name]
	self, err := stablePath()
	if err != nil {
		return err
	}
	path, script, err := a.paths(true)
	if err != nil {
		return err
	}
	settings, before, err := readSettings(path)
	if err != nil {
		return err
	}
	hook := a.hookCommand(self)
	installed, previous, err := settings.remove(script, hook, true)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := settings.add(script, hook, previous); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	var mod modFiles
	if name == "claude-code" {
		mod, err = installedMod(modPath(path))
		if err != nil {
			return err
		}
	}
	if choice == "" && mod != nil {
		choice = "redact"
	}
	if choice == "" && !installed && isTerminal(in) && isTerminal(out) {
		choice, err = askPrompts(name, in, out)
		if err != nil {
			return err
		}
	}
	if choice == "redact" {
		if err := checkMod(modPath(path), settings, mod != nil); err != nil {
			return err
		}
	}
	keep := choice != "off"
	changed, err := settings.promptHook(promptCommand(hook), choice == "block" || choice == "redact", keep)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if choice == "" {
		choice = "off"
		if changed {
			choice = "block"
		}
	}
	if script != "" {
		if ours, err := isOurScript(script); err != nil {
			return err
		} else if !ours {
			return fmt.Errorf("there is already another %s, which was left as it is. Nothing was changed", script)
		}
		if err := replaceFile(script, fmt.Appendf(nil, wrapper, shellQuote(self)), 0o755, func() error { return nil }); err != nil {
			return err
		}
	}
	if err := settings.write(path, before); err != nil {
		return err
	}
	// Put the blocking hook in place before enabling automatic rewriting.
	if choice == "redact" {
		if err := writeMod(modPath(path), mod, self); err != nil {
			return fmt.Errorf("blocking configured, but could not install the prompt mod: %w", err)
		}
	} else if mod != nil {
		if err := mod.remove(modPath(path)); err != nil {
			return fmt.Errorf("hooks updated, but could not remove the prompt mod: %w", err)
		}
	}
	_, err = io.WriteString(out, installSummary(name, path, script, choice, styleFor(out)))
	return err
}

// Keep the same layout in plain text. Only the installer writes these
// codes, never redacted content or the JSON returned to hook clients.
type installStyle struct {
	bold, accent, green, yellow, reset string
}

func styleFor(out io.Writer) installStyle {
	if !isTerminal(out) || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return installStyle{}
	}
	return installStyle{
		bold: "\x1b[1m", accent: "\x1b[1;36m", green: "\x1b[32m", yellow: "\x1b[33m", reset: "\x1b[0m",
	}
}

func askPrompts(name string, in io.Reader, out io.Writer) (string, error) {
	s := styleFor(out)
	var menu strings.Builder
	fmt.Fprintf(&menu, "\n%sRedact%s  /  %s%s%s\n\n", s.accent, s.reset, s.bold, agents[name].label, s.reset)
	fmt.Fprintf(&menu, "  %sIncluded%s   Mask likely secrets in shell output and successful MCP results.\n\n", s.green, s.reset)
	fmt.Fprintf(&menu, "  %sHow should Redact handle secrets in your prompts?%s\n\n", s.bold, s.reset)
	modes := []string{"block", "off"}
	if name == "claude-code" {
		modes = []string{"redact", "block", "off"}
	}
	for i, mode := range modes {
		label, detail := "Off", "Leave prompts unchecked"
		switch mode {
		case "redact":
			label, detail = "Redact", "Mask and continue with the Claude Code mod"
		case "block":
			label, detail = "Block", "Stop so you can edit and resubmit"
		}
		suffix := ""
		if i == 0 {
			suffix = "  " + s.green + "(recommended)" + s.reset
		}
		fmt.Fprintf(&menu, "  %s%d%s  %s%-8s%s%s%s\n", s.accent, i+1, s.reset, s.bold, label, s.reset, detail, suffix)
	}
	if name == "claude-code" {
		menu.WriteString("\n  Redact blocks any matches left after masking. Both modes also check\n  scheduled prompts and background agent reports.\n")
	}
	question := "\n" + s.accent + "› " + s.reset + s.bold + "Choose" + s.reset + " " + s.accent + "[1]" + s.reset + " "
	message := menu.String()
	reader := bufio.NewReader(in)
	for {
		if _, err := io.WriteString(out, message+question); err != nil {
			return "", err
		}
		answer, err := reader.ReadSlice('\n')
		if err != nil {
			return "", errors.New("installation cancelled before an answer was received")
		}
		reply := strings.ToLower(strings.TrimSpace(string(answer)))
		for i, mode := range modes {
			if reply == "" || reply == mode || reply == fmt.Sprint(i+1) {
				_, err := io.WriteString(out, "\n")
				return mode, err
			}
		}
		message = s.yellow + "Choose " + strings.Join(modes, ", ") + " or enter a number from the list." + s.reset + "\n"
	}
}

func installSummary(name, path, script, mode string, s installStyle) string {
	prompts := mode != "off"
	var b strings.Builder
	fmt.Fprintf(&b, "%sRedact configured for %s%s\n\n", s.bold, agents[name].label, s.reset)
	row := func(label, color, status, detail string) {
		fmt.Fprintf(&b, "  %-15s%s%-11s%s%s\n", label, color, status, s.reset, detail)
	}
	if name == "codex" {
		row("Shell output", s.green, "Masked", "When the command ends, even on failure")
		row("Live output", s.yellow, "Unchecked", "While the command is running")
	} else {
		row("Shell output", s.green, "Masked", "Including failed commands")
	}
	row("MCP results", s.green, "Masked", "On success. Errors pass through.")
	if mode == "redact" {
		row("Prompts", s.green, "Masked", "Plain text. Remaining matches are blocked.")
	} else if prompts {
		row("Prompts", s.accent, "Blocked", "On a likely secret. Edit and resubmit.")
	} else {
		row("Prompts", s.yellow, "Unchecked", "Prompt protection is off")
	}
	row("Other inputs", s.yellow, "Unchecked", "Direct file reads, attachments and tool arguments")
	if prompts || name == "codex" {
		b.WriteString("\nLocal history may retain the original text.\n")
	}
	if script != "" && os.Getenv(projectName) != "" {
		fmt.Fprintf(&b, "\n%sWarning%s  %s is set here. If set in your shell, failed commands pass through unchecked.\n", s.yellow, s.reset, projectName)
	}
	fmt.Fprintf(&b, "\nSettings  %s\n", path)
	if script != "" {
		fmt.Fprintf(&b, "Wrapper   %s\n", script)
	}
	if mode == "redact" {
		fmt.Fprintf(&b, "Mod       %s\n", modPath(path))
		b.WriteString("If the mod doesn't load, the submission hook can still block matches.\n")
	}
	if name == "codex" {
		b.WriteString("\n" + s.bold + "Start a new Codex session." + s.reset + " In " + s.accent + "/hooks" + s.reset + ", review and trust\n  PostToolUse       redact hook codex\n")
		if prompts {
			b.WriteString("  UserPromptSubmit  redact hook codex --prompts\n")
		}
	} else {
		b.WriteString("\n" + s.bold + "Start a new Claude Code session" + s.reset + " to activate the hooks.\n")
	}
	b.WriteString("\nAsk the agent to run  printf '%s=%s\\n' DB_PASSWORD hunter2; false\nExpect DB_PASSWORD=[REDACTED] or a marker with an ID if enabled.\n\n")
	if name == "claude-code" && mode != "redact" {
		b.WriteString("Mask prompts     redact install claude-code --prompts=redact\n")
	}
	if mode != "block" {
		fmt.Fprintf(&b, "Block prompts    redact install %s --prompts=block\n", name)
	}
	if prompts {
		fmt.Fprintf(&b, "Skip prompts     redact uninstall %s --prompts\n", name)
	}
	fmt.Fprintf(&b, "Uninstall        redact uninstall %s\n", name)
	return b.String()
}

func uninstall(name string, promptsOnly bool, out io.Writer) error {
	a := agents[name]
	path, script, err := a.paths(false)
	if err != nil {
		return err
	}
	self, err := os.Executable() // go run is fine here
	if err != nil {
		return err
	}
	settings, before, err := readSettings(path)
	if err != nil {
		return err
	}
	hadPrompts, err := settings.promptHook(promptCommand(a.hookCommand(self)), false, false)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	var mod modFiles
	if name == "claude-code" {
		mod, err = installedMod(modPath(path))
		if err != nil {
			return err
		}
	}
	ours, removed := false, false
	if !promptsOnly {
		if script != "" {
			if ours, err = isOurScript(script); err != nil {
				return err
			}
			// Remove a dangling prefix, but keep it if another program is there.
			if _, err := os.Stat(script); !ours && err == nil {
				script = ""
			}
		}
		removed, _, err = settings.remove(script, a.hookCommand(self), false)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	removed = removed || hadPrompts
	if removed {
		if err := settings.write(path, before); err != nil {
			return err
		}
	}
	if mod != nil {
		if err := mod.remove(modPath(path)); err != nil {
			return err
		}
		removed = true
	}
	if promptsOnly {
		_, err = io.WriteString(out, "Prompt protection off from the next session. Tool hooks unchanged.\n")
		return err
	}
	msg := "Done. From its next session on, it gets everything as it is again.\n"
	if ours {
		// Only now, and not removed: sessions that are open still run their
		// commands through it.
		switch b, err := os.ReadFile(script); {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return err
		case !bytes.Contains(b, []byte(passThroughMark)):
			if err := replaceFile(script, []byte(passThrough), 0o755, func() error { return nil }); err != nil {
				return err
			}
			removed = true
			fallthrough
		default:
			msg += "Sessions that are open now run commands without hiding anything. Once they are restarted, " + script + " can go.\n"
		}
	}
	if !removed {
		msg = "Nothing to undo: it was not installed.\n" + strings.TrimPrefix(msg, "Done. From its next session on, it gets everything as it is again.\n")
	}
	_, err = io.WriteString(out, msg)
	return err
}

// isOurScript says whether this program may write or remove the file: it wrote
// it, or there is none. It may be a link by now, as dotfiles managers make them.
func isOurScript(path string) (bool, error) {
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) { // a link to nothing
		return false, nil
	}
	return bytes.Contains(b, []byte("\n"+wrapperMark)), err
}

func (a agent) hookCommand(self string) string { return shellQuote(self) + " " + a.hook }

// goRun matches where go run puts a program: in a temporary directory, or in the
// build cache.
var goRun = regexp.MustCompile(`/go-build\d+/b\d+/exe/|/[0-9a-f]{64}-d/`)

// stablePath returns the path of this program that stays the same after an
// update. Homebrew, for one, has the version in the real path, and a link in
// the PATH.
func stablePath() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if goRun.MatchString(self) {
		return "", errors.New("go run removes this program when it ends. Install it first: go install github.com/skyhook-io/redact/cmd/redact@latest")
	}
	if path, err := exec.LookPath("redact"); err == nil {
		a, aerr := os.Stat(self)
		b, berr := os.Stat(path)
		if aerr == nil && berr == nil && os.SameFile(a, b) {
			return filepath.Abs(path)
		}
	}
	return self, nil
}

// object is a JSON object whose fields keep their order and their text.
type object []field

type field struct {
	key   string
	value json.RawMessage
}

func (o *object) UnmarshalJSON(b []byte) error {
	*o = nil
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return errors.New("there is something else where an object should be")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		f := field{key: key.(string)}
		if slices.ContainsFunc(*o, func(other field) bool { return other.key == f.key }) {
			return fmt.Errorf("%s is there twice", f.key)
		}
		if err := dec.Decode(&f.value); err != nil {
			return err
		}
		*o = append(*o, f)
	}
	return nil
}

func (o object) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		key, err := engine.Encode(f.key, "")
		if err != nil {
			return nil, err
		}
		b.Write(key)
		b.WriteByte(':')
		b.Write(f.value)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// read decodes the field into v, and leaves v alone if there is none.
func (o object) read(key string, v any) error {
	for _, f := range o {
		if f.key == key {
			if err := json.Unmarshal(f.value, v); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		}
	}
	return nil
}

// set replaces the field or adds it at the end. A nil v removes it.
func (o *object) set(key string, v any) error {
	var value json.RawMessage
	if v != nil {
		var err error
		if value, err = engine.Encode(v, ""); err != nil {
			return err
		}
	}
	for i, f := range *o {
		if f.key == key {
			if v == nil {
				*o = append((*o)[:i], (*o)[i+1:]...)
			} else {
				(*o)[i].value = value
			}
			return nil
		}
	}
	if v != nil {
		*o = append(*o, field{key, value})
	}
	return nil
}

// readSettings also returns the content of the file. There are no fields if it
// doesn't exist yet.
func readSettings(path string) (object, []byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if _, lerr := os.Lstat(path); lerr == nil {
			return nil, nil, fmt.Errorf("%s is a link to a file that is not there", path)
		}
		return nil, nil, nil
	}
	if err == nil && len(bytes.TrimSpace(b)) == 0 {
		return nil, b, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var o object
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, nil, fmt.Errorf("%s could not be read, so it was left as it is: %w", path, err)
	}
	return o, b, nil
}

// parts returns the fields that this program changes.
func (o object) parts() (env, hooks object, post []json.RawMessage, err error) {
	err = errors.Join(o.read("env", &env), o.read("hooks", &hooks))
	if err == nil {
		err = hooks.read("PostToolUse", &post)
	}
	return env, hooks, post, err
}

// add puts in the hook and, if there is a script, the prefix that names it.
func (o *object) add(script, hook string, previous object) error {
	env, hooks, post, err := o.parts()
	if err != nil {
		return err
	}
	var disabled bool
	if err := o.read("disableAllHooks", &disabled); err != nil {
		return err
	}
	if disabled {
		return errors.New("disableAllHooks is set, so the results of MCP tools would not be covered. Nothing was changed")
	}
	if script != "" {
		var project string
		if err := env.read(projectName, &project); err != nil {
			return err
		}
		if project != "" {
			return fmt.Errorf("%s is set here, and with it nothing is hidden in what failed commands print. Remove it, as Claude Code sets it where it is needed. Nothing was changed", projectName)
		}
		var prefix string
		if err := env.read(prefixName, &prefix); err != nil {
			return err
		}
		if prefix != "" {
			return fmt.Errorf("%s is already set to something else, and there can be only one. Nothing was changed", prefixName)
		}
		if err := errors.Join(env.set(prefixName, script), o.set("env", env)); err != nil {
			return err
		}
	}
	if err := previous.commandHook(hook); err != nil {
		return err
	}
	var entry object
	if err := errors.Join(entry.set("matcher", hookMatcher), entry.set("hooks", []object{previous})); err != nil {
		return err
	}
	encoded, err := entry.MarshalJSON()
	if err != nil {
		return err
	}
	return errors.Join(hooks.set("PostToolUse", append(post, encoded)), o.set("hooks", hooks))
}

// Retain options such as a custom timeout across upgrades. Both hooks
// need a synchronous command for the client to use the result.
func (h *object) commandHook(command string) error {
	return errors.Join(h.set("type", "command"), h.set("command", command),
		h.set("async", nil), h.set("asyncRewake", nil))
}

// Codex 0.171 ignores onFailure. Both clients recognize exit 2 as a
// rejection when redact is unavailable. The login shell need not be POSIX.
func promptCommand(hook string) string {
	return hook + ` --prompts || /bin/sh -c "echo Redact could not check this prompt. >&2; exit 2"`
}

// promptHook keeps prompt protection enabled across ordinary reinstalls.
func (o *object) promptHook(command string, enable, installing bool) (bool, error) {
	var hooks object
	if err := o.read("hooks", &hooks); err != nil {
		return false, err
	}
	previous, err := hooks.removeHook(promptEvent, "", command)
	if err != nil || previous == nil && !enable {
		return false, err
	}
	if installing {
		var entries []json.RawMessage
		if err := hooks.read(promptEvent, &entries); err != nil {
			return false, err
		}
		if err := errors.Join(previous.commandHook(command), previous.set("onFailure", "block")); err != nil {
			return false, err
		}
		raw, err := engine.Encode(map[string][]object{"hooks": {previous}}, "")
		if err != nil {
			return false, err
		}
		if err := hooks.set(promptEvent, append(entries, raw)); err != nil {
			return false, err
		}
	}
	return true, o.setOrRemove("hooks", hooks, len(hooks) == 0)
}

// removeHook removes all matching commands and returns the first for reuse.
func (hooks *object) removeHook(event, match, hook string) (object, error) {
	var entries []json.RawMessage
	if err := hooks.read(event, &entries); err != nil {
		return nil, err
	}
	var first object
	var kept []json.RawMessage
	for _, raw := range entries {
		var entry object
		var matcher string
		var commands, others []json.RawMessage
		err := json.Unmarshal(raw, &entry)
		if err == nil {
			err = errors.Join(entry.read("matcher", &matcher), entry.read("hooks", &commands))
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", event, err)
		}
		for _, c := range commands {
			var h object
			var command string
			if err := json.Unmarshal(c, &h); err != nil {
				return nil, fmt.Errorf("%s: %w", event, err)
			}
			if err := h.read("command", &command); err != nil {
				return nil, fmt.Errorf("%s: %w", event, err)
			}
			if matcher != match || !isOurHook(command, hook) {
				others = append(others, c)
			} else if first == nil {
				first = h
			}
		}
		if len(others) < len(commands) {
			if len(others) == 0 {
				continue
			}
			if err := entry.set("hooks", others); err != nil {
				return nil, err
			}
			if raw, err = entry.MarshalJSON(); err != nil {
				return nil, err
			}
		}
		kept = append(kept, raw)
	}
	if first == nil {
		return nil, nil
	}
	return first, hooks.setOrRemove(event, kept, len(kept) == 0)
}

// remove takes out what add put in, returning whether anything changed and the previous command.
// Reinstalls keep the empty objects so their keys stay in the same place.
func (o *object) remove(script, hook string, reinstall bool) (bool, object, error) {
	env, hooks, _, err := o.parts()
	if err != nil {
		return false, nil, err
	}
	previous, err := hooks.removeHook("PostToolUse", hookMatcher, hook)
	if err != nil {
		return false, nil, err
	}
	removed := previous != nil
	if removed {
		if err := o.setOrRemove("hooks", hooks, !reinstall && len(hooks) == 0); err != nil {
			return false, nil, err
		}
	}
	var prefix string
	if err := env.read(prefixName, &prefix); err != nil {
		return false, nil, err
	}
	if isOurPrefix(prefix, script, removed) {
		removed = true
		if err := env.set(prefixName, nil); err != nil {
			return false, nil, err
		}
		if err := o.setOrRemove("env", env, !reinstall && len(env) == 0); err != nil {
			return false, nil, err
		}
	}
	return removed, previous, nil
}

func (o *object) setOrRemove(key string, v any, remove bool) error {
	if remove {
		v = nil
	}
	return o.set(key, v)
}

// isOurHook also knows the hook of a redact that was somewhere else: one quoted
// path, as hookCommand writes it, and nothing else.
func isOurHook(command, hook string) bool {
	path, ok := hookPath(command, hook)
	return command == hook || ok && filepath.Base(path) == "redact"
}

// hookPath recognizes only the single shell-quoted path written by install.
func hookPath(command, hook string) (string, bool) {
	quoted, ok := strings.CutSuffix(command, hook[strings.LastIndex(hook, "' ")+1:])
	if !ok || len(quoted) < 2 {
		return "", false
	}
	path := strings.ReplaceAll(quoted[1:len(quoted)-1], `'\''`, "'")
	return path, shellQuote(path) == quoted
}

// isOurPrefix also knows the script by another path to it. If our hook was there
// too, it also knows the path from before the directory was moved.
func isOurPrefix(prefix, script string, hadHook bool) bool {
	if script == "" || prefix == "" {
		return false
	}
	if prefix == script {
		return true
	}
	there, err := os.Stat(prefix)
	if errors.Is(err, fs.ErrNotExist) {
		return hadHook && filepath.Base(prefix) == filepath.Base(script)
	}
	st, serr := os.Stat(script)
	return err == nil && serr == nil && os.SameFile(there, st)
}

// write replaces the file, unless somebody else has changed it since it had the
// content before.
func (o object) write(path string, before []byte) error {
	compact, err := o.MarshalJSON()
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := json.Indent(&b, compact, "", "  "); err != nil {
		return err
	}
	b.WriteByte('\n')
	return replaceFile(path, b.Bytes(), 0o600, func() error {
		now, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if !bytes.Equal(now, before) {
			return fmt.Errorf("%s has just been changed by something else, so it was left as it is; try again", path)
		}
		return nil
	})
}

// replaceFile replaces a file in one step, so that nobody reads half of it. It
// keeps the permissions of the old one, and a link to it. check comes last.
func replaceFile(path string, b []byte, mode fs.FileMode, check func() error) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	if st, err := os.Stat(path); err == nil && mode&0o111 == 0 {
		mode = st.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".redact-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err = errors.Join(err, tmp.Chmod(mode), tmp.Close()); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// shellQuote returns s as one word for sh.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
