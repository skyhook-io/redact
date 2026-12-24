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

	"github.com/skyhook-io/redact/internal/engine"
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
		if cfg.count == 0 {
			fmt.Fprintf(out, "Rules: built-ins only, settings from %s\n", cfg.path)
		} else {
			fmt.Fprintf(out, "Rules: built-ins plus %d from %s\n", cfg.count, cfg.path)
		}
		if cfg.ids {
			fmt.Fprintln(out, "Redaction IDs: on, local to each hook call")
		}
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
		installed, mode, err := agents[name].checkSetup(self, name == "codex", cfg.ids)
		switch {
		case err != nil:
			failed = true
			fmt.Fprintf(&result, "%s: %v\n", name, err)
		case !installed:
			fmt.Fprintf(&result, "%s: no redact hook found. To set up, run redact install %s\n", name, name)
		default:
			ready = true
			fmt.Fprintf(&result, "%s: local settings and sample redaction passed.\n", name)
			if mode == "redact" {
				result.WriteString("  Prompt masking and backup blocking configured. Check that the mod loads in a new session. Local history may still contain the original.\n")
			} else if mode == "block" {
				result.WriteString("  Prompt blocking configured. Local history may still contain the original.\n")
			} else {
				recommended := "block"
				if name == "claude-code" {
					recommended = "redact"
				}
				fmt.Fprintf(&result, "  Prompt protection off. To enable, run redact install %s --prompts=%s\n", name, recommended)
			}
			if name == "codex" {
				result.WriteString("  Check hook trust in Codex with /hooks.\n")
			}
		}
	}
	if ready {
		result.WriteString("In a new session, ask the agent to run\n  printf '%s=%s\\n' DB_PASSWORD hunter2; false\nExpect " + sampleOutput(cfg.ids) + ".\n")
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

func (a agent) checkSetup(self string, codex, ids bool) (installed bool, mode string, err error) {
	path, script, err := a.paths(false)
	if err != nil {
		return false, "", err
	}
	settings, _, err := readSettings(path)
	if err != nil {
		return false, "", fmt.Errorf("cannot read or parse %s", path)
	}
	env, hooks, post, err := settings.parts()
	var disabled bool
	if err != nil || settings.read("disableAllHooks", &disabled) != nil {
		return false, "", fmt.Errorf("invalid hook settings in %s", path)
	}
	hook := a.hookCommand(self)
	found, err := checkHooks(post, path, "PostToolUse", hookMatcher, hook)
	if err != nil {
		return false, "", err
	}
	var entries []json.RawMessage
	if err := hooks.read(promptEvent, &entries); err != nil {
		return false, "", fmt.Errorf("invalid prompt hooks in %s", path)
	}
	prompts, err := checkHooks(entries, path, promptEvent, "", promptCommand(hook))
	if err != nil {
		return false, "", err
	}
	if prompts {
		mode = "block"
	}
	if !codex {
		mod, err := installedMod(modPath(path))
		if err != nil {
			return false, "", err
		}
		if mod != nil {
			if !prompts {
				return false, "", fmt.Errorf("prompt mod present but submission hook missing in %s", path)
			}
			if err := checkMod(modPath(path), settings, true); err != nil {
				return false, "", err
			}
			if !maps.Equal(mod, bundledMod(self)) {
				return false, "", fmt.Errorf("prompt mod differs from this installation in %s", modPath(path))
			}
			mode = "redact"
		}
	}
	if prompts && !found {
		return false, "", fmt.Errorf("prompt hook present but PostToolUse hook missing in %s", path)
	}
	if found && disabled {
		return false, "", fmt.Errorf("disableAllHooks is set in %s", path)
	}
	if script != "" {
		var prefix, project string
		if env.read(prefixName, &prefix) != nil || env.read(projectName, &project) != nil {
			return false, "", fmt.Errorf("invalid shell settings in %s", path)
		}
		if !found && !isOurPrefix(prefix, script, false) {
			return false, "", nil
		}
		if !found {
			return false, "", fmt.Errorf("shell prefix present but PostToolUse hook missing in %s", path)
		}
		if !isOurPrefix(prefix, script, false) {
			return false, "", fmt.Errorf("%s in %s must point to %s", prefixName, path, script)
		}
		if project != "" {
			return false, "", fmt.Errorf("%s in %s prevents shell redaction", projectName, path)
		}
		info, err := os.Stat(script)
		_, execErr := exec.LookPath(script)
		if err != nil || !info.Mode().IsRegular() || execErr != nil {
			return false, "", fmt.Errorf("missing or non-executable shell wrapper at %s", script)
		}
		body, err := os.ReadFile(script)
		if err != nil || string(body) != fmt.Sprintf(wrapper, shellQuote(self)) {
			return false, "", fmt.Errorf("shell wrapper at %s differs from this installation", script)
		}
		if os.Getenv(projectName) != "" {
			return false, "", fmt.Errorf("%s is set here, so the wrapper would pass commands through. Check again in a shell without it", projectName)
		}
	}
	if !found {
		return false, "", nil
	}
	const sample = `{"hook_event_name":"PostToolUse","tool_response":"DB_PASSWORD=hunter2"}`
	var reply bytes.Buffer
	if err := runHook(codex, strings.NewReader(sample), &reply); err != nil ||
		!sampleMasked(reply.String(), ids) || strings.Contains(reply.String(), "hunter2") {
		return false, "", errors.New("sample hook redaction failed")
	}
	if prompts {
		const prompt = `{"hook_event_name":"UserPromptSubmit","prompt":"DB_PASSWORD=hunter2"}`
		reply.Reset()
		if err := runPromptHook(codex, strings.NewReader(prompt), &reply); err != nil ||
			!strings.Contains(reply.String(), `"decision":"block"`) || strings.Contains(reply.String(), "hunter2") {
			return false, "", errors.New("sample prompt check failed")
		}
	}
	return true, mode, nil
}

func sampleOutput(ids bool) string {
	if ids {
		return "DB_PASSWORD=[REDACTED-…] with a 16-digit hex ID"
	}
	return "DB_PASSWORD=[REDACTED]"
}

func sampleMasked(reply string, ids bool) bool {
	_, tail, ok := strings.Cut(reply, "DB_PASSWORD=")
	end := strings.IndexByte(tail, ']')
	return ok && end >= 0 && engine.IsMarker(tail[:end+1]) && (tail[:end+1] != engine.Marker) == ids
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
