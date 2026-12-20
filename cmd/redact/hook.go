package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/skyhook-io/redact/internal/engine"
)

// codexNote goes before a result that Codex gets from the hook, as Codex shows
// it like the message of an error, and without the exit code.
const codexNote = "[redact hid secrets in this result. That alone does not mean that the call failed. An exit code is not shown.]\n"

// runHook is a PostToolUse hook for Claude Code and Codex: it reads the call as
// JSON and, if there is a secret in the result, writes what the agent is to get
// instead. See https://code.claude.com/docs/en/hooks and
// https://developers.openai.com/codex/hooks.
func runHook(in io.Reader, out io.Writer) error {
	var call struct {
		Event    string          `json:"hook_event_name"`
		Turn     string          `json:"turn_id"` // only from Codex
		Response json.RawMessage `json:"tool_response"`
	}
	if err := json.NewDecoder(in).Decode(&call); err != nil {
		return fmt.Errorf("coding agents run this as a hook, and it got something else: %w", err)
	}
	if call.Event != "PostToolUse" {
		return errors.New("this is for PostToolUse, the only event whose hook can change a result")
	}
	if len(call.Response) == 0 {
		return nil
	}
	clean, err := redactResult(call.Response)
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
	if call.Turn != "" {
		text, ok := clean.(string)
		if !ok {
			b, err := engine.Encode(clean, "")
			if err != nil {
				return err
			}
			text = string(b)
		}
		reply = map[string]any{"decision": "block", "reason": codexNote + text}
	}
	encoded, err := engine.Encode(reply, "")
	if err != nil {
		return err
	}
	_, err = out.Write(append(encoded, '\n'))
	return err
}

// redactResult returns nil if there is nothing to hide.
func redactResult(raw []byte) (any, error) {
	doc, err := engine.Decode(raw)
	if err != nil {
		return nil, err
	}
	found, err := engine.FindObject(doc)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return engine.Object(doc)
}
