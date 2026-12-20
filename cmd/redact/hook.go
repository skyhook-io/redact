package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/skyhook-io/redact/internal/engine"
)

// runHook is a PostToolUse hook for Claude Code: it reads the call as JSON and,
// if there is a secret in the result, writes the result that Claude is to get
// instead. See https://code.claude.com/docs/en/hooks.
func runHook(in io.Reader, out io.Writer) error {
	raw, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	doc, err := engine.Decode(raw)
	if err != nil {
		return fmt.Errorf("%w; Claude Code runs this as a hook", err)
	}
	call, _ := doc.(map[string]any)
	if event, _ := call["hook_event_name"].(string); event != "PostToolUse" {
		return errors.New("this is for PostToolUse, the only event whose hook can change what Claude reads")
	}
	var clean any
	found, err := engine.FindObject(call["tool_response"])
	if err == nil {
		if len(found) == 0 {
			return nil
		}
		clean, err = engine.Object(call["tool_response"])
	}
	if err != nil {
		// Saying nothing would let the result through as it is.
		clean = fmt.Sprintf("[this result is hidden, as redact could not check it: %v]", err)
	}
	encoded, err := engine.Encode(map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":     "PostToolUse",
			"updatedToolOutput": clean,
		},
	}, "")
	if err != nil {
		return err
	}
	_, err = out.Write(append(encoded, '\n'))
	return err
}
