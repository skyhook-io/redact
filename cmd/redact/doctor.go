package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// doctor checks only the settings written by install. Never run a command
// taken from a settings file or print its contents in a diagnostic.
func doctor(names []string, out io.Writer) error {
	if runtime.GOOS == "windows" {
		return errors.New("agent setup requires macOS, Linux or WSL")
	}
	cfg, err := loadConfig(nil, false)
	if err != nil {
		return err
	}
	if cfg.path != "" {
		fmt.Fprintf(out, "Rules: built-ins plus %d from %s\n", cfg.count, cfg.path)
	} else if home, e := os.UserHomeDir(); e != nil || !filepath.IsAbs(home) || home == os.DevNull {
		fmt.Fprintln(out, "Rules: built-ins only (home directory unavailable)")
	} else {
		fmt.Fprintln(out, "Rules: built-ins only")
	}
	self, err := stablePath()
	if err != nil {
		return err
	}
	if _, err := exec.LookPath(self); err != nil {
		return fmt.Errorf("cannot execute redact at %s", self)
	}
	if len(names) == 0 {
		names = slices.Sorted(maps.Keys(agents))
	}
	var result strings.Builder
	ready, failed := false, false
	for _, name := range names {
		installed, prompts, err := agents[name].checkSetup(self, name == "codex")
		switch {
		case err != nil:
			failed = true
			fmt.Fprintf(&result, "%s: %v\n", name, err)
		case !installed:
			fmt.Fprintf(&result, "%s: no redact hook found. To set up, run redact install %s\n", name, name)
		default:
			ready = true
			fmt.Fprintf(&result, "%s: local settings and sample redaction passed.\n", name)
			if prompts {
				result.WriteString("  Prompt blocking configured. Local history may still contain the original.\n")
			} else {
				fmt.Fprintf(&result, "  Prompt blocking off. To enable, run redact install %s --prompts\n", name)
			}
			if name == "codex" {
				result.WriteString("  Check hook trust in Codex with /hooks.\n")
			}
		}
	}
	if ready {
		result.WriteString("In a new session, ask the agent to run\n  printf '%s=%s\\n' DB_PASSWORD hunter2; false\nExpect DB_PASSWORD=[REDACTED].\n")
	}
	if _, err := io.WriteString(out, result.String()); err != nil {
		return err
	}
	if failed {
		return errors.New("local setup check failed")
	}
	if !ready {
		return errors.New("no redact hooks installed")
	}
	return nil
}

func (a agent) checkSetup(self string, codex bool) (installed, prompts bool, err error) {
	path, script, err := a.paths(false)
	if err != nil {
		return false, false, err
	}
	settings, _, err := readSettings(path)
	if err != nil {
		return false, false, fmt.Errorf("cannot read or parse %s", path)
	}
	env, hooks, post, err := settings.parts()
	var disabled bool
	if err != nil || settings.read("disableAllHooks", &disabled) != nil {
		return false, false, fmt.Errorf("invalid hook settings in %s", path)
	}
	hook := a.hookCommand(self)
	found, err := checkHooks(post, path, "PostToolUse", hookMatcher, hook)
	if err != nil {
		return false, false, err
	}
	var entries []json.RawMessage
	if err := hooks.read(promptEvent, &entries); err != nil {
		return false, false, fmt.Errorf("invalid prompt hooks in %s", path)
	}
	prompts, err = checkHooks(entries, path, promptEvent, "", promptCommand(hook))
	if err != nil {
		return false, false, err
	}
	if prompts && !found {
		return false, false, fmt.Errorf("prompt hook present but PostToolUse hook missing in %s", path)
	}
	if found && disabled {
		return false, false, fmt.Errorf("disableAllHooks is set in %s", path)
	}
	if script != "" {
		var prefix, project string
		if env.read(prefixName, &prefix) != nil || env.read(projectName, &project) != nil {
			return false, false, fmt.Errorf("invalid shell settings in %s", path)
		}
		if !found && !isOurPrefix(prefix, script, false) {
			return false, false, nil
		}
		if !found {
			return false, false, fmt.Errorf("shell prefix present but PostToolUse hook missing in %s", path)
		}
		if !isOurPrefix(prefix, script, false) {
			return false, false, fmt.Errorf("%s in %s must point to %s", prefixName, path, script)
		}
		if project != "" {
			return false, false, fmt.Errorf("%s in %s prevents shell redaction", projectName, path)
		}
		info, err := os.Stat(script)
		_, execErr := exec.LookPath(script)
		if err != nil || !info.Mode().IsRegular() || execErr != nil {
			return false, false, fmt.Errorf("missing or non-executable shell wrapper at %s", script)
		}
		body, err := os.ReadFile(script)
		if err != nil || string(body) != fmt.Sprintf(wrapper, shellQuote(self)) {
			return false, false, fmt.Errorf("shell wrapper at %s differs from this installation", script)
		}
		if os.Getenv(projectName) != "" {
			return false, false, fmt.Errorf("%s is set here, so the wrapper would pass commands through. Check again in a shell without it", projectName)
		}
	}
	if !found {
		return false, false, nil
	}
	const sample = `{"hook_event_name":"PostToolUse","tool_response":"DB_PASSWORD=hunter2"}`
	var reply bytes.Buffer
	if err := runHook(codex, strings.NewReader(sample), &reply); err != nil ||
		!strings.Contains(reply.String(), "DB_PASSWORD=[REDACTED]") || strings.Contains(reply.String(), "hunter2") {
		return false, false, errors.New("sample hook redaction failed")
	}
	if prompts {
		const prompt = `{"hook_event_name":"UserPromptSubmit","prompt":"DB_PASSWORD=hunter2"}`
		reply.Reset()
		if err := runPromptHook(codex, strings.NewReader(prompt), &reply); err != nil ||
			!strings.Contains(reply.String(), `"decision":"block"`) || strings.Contains(reply.String(), "hunter2") {
			return false, false, errors.New("sample prompt check failed")
		}
	}
	return true, prompts, nil
}

func checkHooks(entries []json.RawMessage, path, event, match, hook string) (bool, error) {
	found := false
	for _, raw := range entries {
		var entry object
		var matcher string
		var hooks []object
		if json.Unmarshal(raw, &entry) != nil || entry.read("matcher", &matcher) != nil || entry.read("hooks", &hooks) != nil {
			return false, fmt.Errorf("invalid %s entry in %s", event, path)
		}
		for _, h := range hooks {
			var command, kind string
			if h.read("command", &command) != nil || h.read("type", &kind) != nil {
				return false, fmt.Errorf("invalid %s hook in %s", event, path)
			}
			if !isOurHook(command, hook) {
				// A moved binary may have had a custom name. Report a broken
				// command without claiming ownership of it or running it.
				if old, ok := hookPath(command, hook); ok && matcher == match && kind == "command" && filepath.IsAbs(old) {
					if _, err := exec.LookPath(old); err != nil {
						return false, fmt.Errorf("unavailable %s executable path in %s", event, path)
					}
				}
				continue
			}
			var async, rewake bool
			if h.read("async", &async) != nil || h.read("asyncRewake", &rewake) != nil || async || rewake {
				return false, fmt.Errorf("redact hook in %s must run synchronously", path)
			}
			if matcher != match || kind != "command" || command != hook {
				return false, fmt.Errorf("hook in %s differs from this installation. Check the matcher, type and executable path", path)
			}
			if event == promptEvent {
				var failure string
				if h.read("onFailure", &failure) != nil || failure != "block" {
					return false, fmt.Errorf("prompt hook in %s must block on failure", path)
				}
			}
			found = true
		}
	}
	return found, nil
}
