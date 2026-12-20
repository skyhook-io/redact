package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Claude Code gets two settings. CLAUDE_CODE_SHELL_PREFIX sends every shell
// command through wrapper, which hides secrets before Claude Code sees them,
// also in the output of a command that fails or runs in the background. The
// hook does the same for the results of MCP tools. A hook alone can't do it
// all, as it is not asked about calls that failed.
const (
	prefixName  = "CLAUDE_CODE_SHELL_PREFIX"
	hookMatcher = "Bash|mcp__.*"
)

// wrapper is the script that the prefix names. The prefix can't have arguments:
// Claude Code takes it for the path of a program when it starts an MCP server.
//
// Claude Code also runs hooks and MCP servers through it. Their output is a
// protocol, so it must not change. Only they have CLAUDE_PROJECT_DIR:
// https://code.claude.com/docs/en/mcp
const wrapper = `#!/bin/sh
# Written by "redact install claude-code". To remove it: redact uninstall claude-code
# Claude Code runs its shell commands through this, to hide the secrets in what they print.
if [ -n "$CLAUDE_PROJECT_DIR" ]; then
	exec bash -c "$1" # a hook or an MCP server
fi
if [ ! -x %[1]s ]; then
	echo "redact is no longer at "%[1]s", so this command was not run. Install it again, or remove $0 and CLAUDE_CODE_SHELL_PREFIX from the settings of Claude Code." >&2
	exit 127
fi
SHELL="${CLAUDE_CODE_SHELL:-$SHELL}" exec %[1]s -c "$1"
`

type claudeFiles struct{ settings, wrapper string }

func findClaude() (claudeFiles, error) {
	dir := os.Getenv("CLAUDE_CONFIG_DIR")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return claudeFiles{}, err
		}
		dir = filepath.Join(home, ".claude")
	}
	dir, err := filepath.Abs(dir)
	return claudeFiles{filepath.Join(dir, "settings.json"), filepath.Join(dir, "redact-shell")}, err
}

func installClaude(out io.Writer) error {
	if runtime.GOOS == "windows" {
		return errors.New("this doesn't work on Windows yet, only in WSL")
	}
	files, err := findClaude()
	if err != nil {
		return err
	}
	self, err := stablePath()
	if err != nil {
		return err
	}
	settings, err := readSettings(files.settings)
	if err != nil {
		return err
	}
	if err := settings.add(files.wrapper, shellQuote(self)+" hook"); err != nil {
		return fmt.Errorf("%s: %w", files.settings, err)
	}
	if err := os.MkdirAll(filepath.Dir(files.wrapper), 0o700); err != nil {
		return err
	}
	if err := writeFile(files.wrapper, fmt.Appendf(nil, wrapper, shellQuote(self)), 0o755); err != nil {
		return err
	}
	if err := settings.write(files.settings); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, `Done. From its next session on, Claude Code gets shell output and the results of MCP tools without the secrets in them.

To try it, start claude and ask it to run:
  echo DB_PASSWORD=hunter2

Not covered: files that Claude opens with its Read tool, and MCP calls that fail.

Changed  %s
Created  %s
To undo  redact uninstall claude-code
`, files.settings, files.wrapper)
	return err
}

func uninstallClaude(out io.Writer) error {
	files, err := findClaude()
	if err != nil {
		return err
	}
	settings, err := readSettings(files.settings)
	if err != nil {
		return err
	}
	removed, err := settings.remove(files.wrapper)
	if err != nil {
		return fmt.Errorf("%s: %w", files.settings, err)
	}
	if removed {
		if err := settings.write(files.settings); err != nil {
			return err
		}
	}
	// Only now, as without it no command would run.
	err = os.Remove(files.wrapper)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	msg := "Done. Claude Code gets everything as it is again, from its next session on. Sessions that are open now can't run commands any more: restart them.\n"
	if !removed && err != nil {
		msg = "Nothing to undo: it was not installed.\n"
	}
	_, err = io.WriteString(out, msg)
	return err
}

// stablePath returns the path of this program that stays the same after an
// update. Homebrew, for one, has the version in the real path, and a link in
// the PATH.
func stablePath() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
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
		key, err := json.Marshal(f.key)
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
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return err
		}
		value = bytes.TrimSpace(b.Bytes())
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

// readSettings returns no fields if there is no file yet.
func readSettings(path string) (object, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(bytes.TrimSpace(b)) == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var o object
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON, so it was left as it is: %w", path, err)
	}
	return o, nil
}

// parts returns the fields that this program changes.
func (o object) parts() (env, hooks object, post []json.RawMessage, err error) {
	err = errors.Join(o.read("env", &env), o.read("hooks", &hooks))
	if err == nil {
		err = hooks.read("PostToolUse", &post)
	}
	return env, hooks, post, err
}

func (o *object) add(wrapper, hook string) error {
	if _, err := o.remove(wrapper); err != nil { // an earlier installation
		return err
	}
	env, hooks, post, err := o.parts()
	if err != nil {
		return err
	}
	var prefix string
	if err := env.read(prefixName, &prefix); err != nil {
		return err
	}
	if prefix != "" {
		return fmt.Errorf("%s is already set, to %s, and there can be only one. Nothing was changed", prefixName, prefix)
	}
	var entry object
	err = errors.Join(
		entry.set("matcher", hookMatcher),
		entry.set("hooks", []map[string]string{{"type": "command", "command": hook}}),
		env.set(prefixName, wrapper))
	if err != nil {
		return err
	}
	encoded, err := entry.MarshalJSON()
	if err != nil {
		return err
	}
	return errors.Join(
		hooks.set("PostToolUse", append(post, encoded)),
		o.set("env", env),
		o.set("hooks", hooks))
}

// remove takes out what add put in, and says whether there was anything.
func (o *object) remove(wrapper string) (bool, error) {
	env, hooks, post, err := o.parts()
	if err != nil {
		return false, err
	}
	removed := false
	var prefix string
	if err := env.read(prefixName, &prefix); err != nil {
		return false, err
	}
	if prefix == wrapper {
		removed = true
		if err := env.set(prefixName, nil); err != nil {
			return false, err
		}
		if err := o.setOrRemove("env", env, len(env) == 0); err != nil {
			return false, err
		}
	}
	var kept []json.RawMessage
	for _, raw := range post {
		var entry struct {
			Matcher string
			Hooks   []struct{ Command string }
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			return false, fmt.Errorf("PostToolUse: %w", err)
		}
		if entry.Matcher == hookMatcher && len(entry.Hooks) == 1 && isOurHook(entry.Hooks[0].Command) {
			removed = true
			continue
		}
		kept = append(kept, raw)
	}
	if len(kept) < len(post) {
		if err := hooks.setOrRemove("PostToolUse", kept, len(kept) == 0); err != nil {
			return false, err
		}
		if err := o.setOrRemove("hooks", hooks, len(hooks) == 0); err != nil {
			return false, err
		}
	}
	return removed, nil
}

func (o *object) setOrRemove(key string, v any, remove bool) error {
	if remove {
		v = nil
	}
	return o.set(key, v)
}

func isOurHook(command string) bool {
	path, ok := strings.CutSuffix(command, " hook")
	return ok && strings.HasPrefix(filepath.Base(strings.Trim(path, "'")), "redact")
}

func (o object) write(path string) error {
	compact, err := o.MarshalJSON()
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := json.Indent(&b, compact, "", "  "); err != nil {
		return err
	}
	b.WriteByte('\n')
	return writeFile(path, b.Bytes(), 0o600)
}

// writeFile replaces a file in one step, so that nobody reads half of it. It
// keeps the permissions of the old one, and a link to it.
func writeFile(path string, b []byte, mode fs.FileMode) error {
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
	return os.Rename(tmp.Name(), path)
}

// shellQuote returns s as one word for sh.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
