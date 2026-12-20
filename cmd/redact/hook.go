package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/skyhook-io/redact/internal/engine"
)

// codexNote goes before a result that Codex gets from the hook, as Codex shows
// it like the message of an error, and without the exit code.
const codexNote = "[redact hid secrets in this result. That alone does not mean that the call failed. An exit code is not shown.]\n"

// Codex gives a hook only the start and the end of a long result, though its
// scripts get all of it. codexCut is how such a result begins, and codexGap is
// between the two parts. What comes after the gap can't be checked, as the line
// that says what it is may be missing, such as the start of a Secret.
const (
	codexCut = "Warning: truncated output (original token count:"
	cutNote  = "[redact: this result was too long to check, so you get only its beginning. That does not mean that the call failed. To get the rest, write the output to a file and print it in parts.]\n"
)

var codexGap = regexp.MustCompile(`…\d+ (tokens|chars) truncated…`)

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
	var cut bool
	err := json.NewDecoder(in).Decode(&call)
	if err == nil {
		if call.Event != "PostToolUse" {
			return errors.New("this is for PostToolUse, the only event whose hook can change a result")
		}
		if len(call.Response) == 0 {
			return nil
		}
		clean, cut, err = redactResult(codex, call.Response)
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
		if cut {
			note = cutNote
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

// redactResult returns nil if there is nothing to hide. It says whether a part
// of the result is missing.
func redactResult(codex bool, raw []byte) (clean any, cut bool, err error) {
	doc, err := engine.Decode(raw)
	if err != nil {
		return nil, false, err
	}
	if codex {
		removeMeta(doc)
		if s, _ := doc.(string); strings.HasPrefix(s, codexCut) {
			cut = true
			gap := codexGap.FindStringIndex(s)
			if gap == nil {
				return "", true, nil
			}
			doc = s[:gap[1]]
		}
	}
	found, err := engine.FindObject(doc)
	if err != nil || len(found) == 0 && !cut {
		return nil, false, err
	}
	clean, err = engine.Object(doc)
	return clean, cut, err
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
	if result["structuredContent"] != nil {
		delete(result, "content") // the model gets only one of them
	}
	for _, c := range content {
		if c, ok := c.(map[string]any); ok {
			delete(c, "_meta")
		}
	}
}
