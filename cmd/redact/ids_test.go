package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

var idPattern = regexp.MustCompile(`\[REDACTED-[0-9a-f]{16}\]`)

func TestIDModes(t *testing.T) {
	var last string
	for _, tc := range []struct {
		args []string
		in   string
	}{
		{[]string{"--ids"}, "password=hunter2\r\npassword=hunter2\n"},
		{[]string{"--ids", "--json"}, `{"password":"hunter2","msg":"password=hunter2"}`},
		{[]string{"--ids", "--jsonl"}, "{\"password\":\"hunter2\"}\n{\"password\":\"hunter2\"}"},
	} {
		var out, errOut bytes.Buffer
		code := run(tc.args, strings.NewReader(tc.in), &out, &errOut)
		matches := idPattern.FindAllString(out.String(), -1)
		if code != 0 || len(matches) != 2 || matches[0] != matches[1] || matches[0] == last || strings.Contains(out.String(), "hunter2") || errOut.Len() != 0 {
			t.Fatalf("%v: %d %q %q", tc.args, code, &out, &errOut)
		}
		last = matches[0]
	}
}

func TestIDConfig(t *testing.T) {
	path := rulesFile(t, `{"fields":["internal_ref"],"ids":true}`)
	for _, tc := range []struct {
		args     []string
		in, want string
		status   int
	}{
		{nil, `{"internal_ref":1234}`, "{\"internal_ref\":\"ID\"}", 0},
		{[]string{"--json"}, `{"internal_ref":1234}`, "{\"internal_ref\":\"ID\"}\n", 0},
		{[]string{"--ids=false"}, "internal_ref=abc", "internal_ref=[REDACTED]", 0},
		{[]string{"--ids", "--check"}, "internal_ref=abc", "", 1},
		{[]string{"--ids", "--explain"}, "internal_ref=abc", "1:14 custom-field\n", 0},
		{[]string{"--ids", "--check"}, "internal_ref=[REDACTED-0123456789abcdef]", "", 0},
		{[]string{"--ids", "--explain"}, "internal_ref=[REDACTED-0123456789abcdef]", "", 0},
		{[]string{"--ids", "--json"}, "{", "", 1},
	} {
		var out, stderr bytes.Buffer
		code := run(tc.args, strings.NewReader(tc.in), &out, &stderr)
		if code != tc.status || idPattern.ReplaceAllString(out.String(), "ID") != tc.want || (stderr.Len() != 0) != (tc.in == "{") {
			t.Errorf("%s %v: exit %d, %q %q", tc.in, tc.args, code, &out, &stderr)
		}
	}
	for _, s := range []string{`{"ids":"true"}`, `{"ids":null}`, `{"ids":true,"ids":false}`, `{"ids":42}`} {
		if _, err := parseConfig([]byte(s), false); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	cmd := program(t, "--config", path, "-c", `echo internal_ref=hunter2; echo password=hunter2 >&2; exit 7`)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	id := idPattern.FindString(out.String())
	if err == nil || cmd.ProcessState.ExitCode() != 7 || id == "" || out.String() != "internal_ref="+id+"\n" || stderr.String() != "password="+id+"\n" {
		t.Fatalf("shell %v: %q %q", err, &out, &stderr)
	}
}

func TestIDShellOverrides(t *testing.T) {
	const shell = "echo password=hunter2; echo password=hunter2 >&2"
	for _, ids := range []bool{true, false} {
		flag := "--ids"
		if !ids {
			flag = "--ids=false"
			rulesFile(t, `{"ids":true}`)
		}
		cmd := program(t, flag, "-c", shell)
		var out, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &stderr
		want := "password=[REDACTED]\n"
		if ids {
			want = "password=ID\n"
		}
		if err := cmd.Run(); err != nil || out.String() != stderr.String() ||
			idPattern.ReplaceAllString(out.String(), "ID") != want {
			t.Fatalf("%s: %v %q %q", flag, err, out.String(), stderr.String())
		}
	}
}

func TestIDHooks(t *testing.T) {
	rulesFile(t, `{"ids":true}`)
	claudeDir(t, "")
	for _, agent := range []string{"claude-code", "codex"} {
		mustRun(t, "install", agent, "--prompts=block")
		result := mustRun(t, "doctor", agent)
		if !strings.Contains(result, "sample redaction passed") || !strings.Contains(result, "16-digit") {
			t.Fatal(result)
		}
		var prev string
		for range 2 {
			const event = `{"hook_event_name":"PostToolUse","tool_response":{"content":[{"text":"password=hunter2"}],"structuredContent":{"password":"hunter2"}}}`
			var out bytes.Buffer
			code := run([]string{"hook", agent}, strings.NewReader(event), &out, &out)
			ids := idPattern.FindAllString(out.String(), -1)
			if code != 0 || len(ids) != 2 || ids[0] != ids[1] || ids[0] == prev || strings.Contains(out.String(), "hunter2") {
				t.Fatalf("%s: %s", agent, out.String())
			}
			prev = ids[0]
		}
	}
}
