package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/skyhook-io/redact/internal/engine"
)

const promptEvent = "UserPromptSubmit"

// A submit hook can reject the prompt. Any text added as context would
// accompany the original, so never print the prompt or a rewritten copy.
func runPromptHook(codex bool, in io.Reader, out io.Writer) error {
	const maxEvent = 8 << 20
	reason := "Redact could not check this prompt. Check the hook and try again."
	data, err := io.ReadAll(io.LimitReader(in, maxEvent+1))
	if err == nil && len(data) <= maxEvent && utf8.Valid(data) {
		doc, err := engine.Decode(data)
		call, _ := doc.(map[string]any)
		prompt, ok := call["prompt"].(string)
		cfg, configErr := loadConfig(nil, false)
		if configErr != nil {
			reason = "Redact could not load the rules. Run redact doctor and try again."
		} else if err == nil && ok && call["hook_event_name"] == promptEvent {
			clean := cfg.rules.Text(prompt)
			if clean == prompt {
				return nil
			}
			// Locate the first changed line without exposing the text or
			// treating an already masked value as a new match.
			i := 0
			for i < len(prompt) && i < len(clean) && prompt[i] == clean[i] {
				i++
			}
			line := 1 + strings.Count(prompt[:i], "\n")
			reason = fmt.Sprintf("Redact blocked a possible secret on line %d. Edit the prompt or run it through redact and resubmit. Local history may retain the original.", line)
		}
	}
	reply := map[string]any{"decision": "block", "reason": reason}
	if !codex {
		reply["hookSpecificOutput"] = map[string]any{
			"hookEventName": promptEvent, "suppressOriginalPrompt": true,
		}
	}
	return json.NewEncoder(out).Encode(reply)
}

// codexNote goes before a result that Codex gets from the hook, as Codex shows
// it like the message of an error, and without the exit code.
const codexNote = "[redact hid secrets in this result. That alone does not mean that the call failed. An exit code is not shown.]\n"

// Codex gives a hook only the start and the end of a long result, though its
// scripts get all of it. codexCut is how such a result begins. The parts can't be
// checked either, as the line that says what a value is may be missing: kubectl
// prints "kind: Secret" last. So the agent gets cutNote instead.
const (
	codexCut = "Warning: truncated output (original token count:"
	cutNote  = "[redact: this result was too long to check for secrets, so it is hidden. That does not mean that the call failed. If the command only reads, run it again as: d=$(mktemp -d); redact -c 'command' > $d/out 2> $d/err; ls -l $d/*   Then print these files in parts. If it changes something, don't repeat it, but look at what it did.]"
)

// runHook is a PostToolUse hook for Claude Code and Codex: it reads the call as
// JSON and, if there is a secret in the result, writes what the agent is to get
// instead. See https://code.claude.com/docs/en/hooks and
// https://developers.openai.com/codex/hooks.
func runHook(codex bool, in io.Reader, out io.Writer) error {
	var call struct {
		Event    string          `json:"hook_event_name"`
		Response json.RawMessage `json:"tool_response"`
	}
	var clean any
	err := json.NewDecoder(in).Decode(&call)
	if err == nil {
		if call.Event != "PostToolUse" {
			return errors.New("this is for PostToolUse, the only event whose hook can change a result")
		}
		if len(call.Response) == 0 {
			return nil
		}
		cfg, configErr := loadConfig(nil, false)
		if configErr != nil {
			err = errors.New("invalid redaction config, run redact doctor")
		} else {
			clean, err = cfg.redactResult(codex, call.Response)
		}
	}
	if err != nil {
		// Saying nothing would let the result through as it is.
		clean = fmt.Sprintf("[this result is hidden, as redact could not check it: %v]", err)
	}
	if clean == nil {
		return nil
	}

	reply := map[string]any{"hookSpecificOutput": map[string]any{
		"hookEventName":     "PostToolUse",
		"updatedToolOutput": clean,
	}}
	if codex {
		text, ok := clean.(string)
		if !ok {
			b, err := engine.Encode(clean, "")
			if err != nil {
				return err
			}
			text = string(b)
		}
		note := codexNote
		if err != nil || clean == cutNote {
			note = "" // the text says it
		}
		reply = map[string]any{"decision": "block", "reason": note + text}
	}
	encoded, err := engine.Encode(reply, "")
	if err != nil {
		return err
	}
	_, err = out.Write(append(encoded, '\n'))
	return err
}

// redactResult returns nil if there is nothing to hide.
func (cfg configuration) redactResult(codex bool, raw []byte) (any, error) {
	doc, err := engine.Decode(raw)
	if err != nil {
		return nil, err
	}
	if codex {
		removeMeta(doc)
		if s, _ := doc.(string); strings.HasPrefix(s, codexCut) {
			return cutNote, nil
		}
	}
	found, err := cfg.rules.FindObject(doc)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return cfg.rules.Object(doc)
}

// removeMeta takes out the parts of an MCP result that Codex keeps from the
// model. It gives them to a hook, but the hook's answer goes to the model.
func removeMeta(doc any) {
	result, ok := doc.(map[string]any)
	if !ok {
		return
	}
	delete(result, "_meta")
	content, _ := result["content"].([]any)
	for _, c := range content {
		if c, ok := c.(map[string]any); ok {
			delete(c, "_meta")
			if resource, ok := c["resource"].(map[string]any); ok {
				delete(resource, "_meta")
			}
		}
	}
}
