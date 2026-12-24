package compare

import (
	"slices"
	"testing"

	"github.com/skyhook-io/redact/internal/cases"
	"github.com/zricethezav/gitleaks/v8/report"
)

func TestGitleaksText(t *testing.T) {
	tool, err := SetupOne("gitleaks", Options{})
	if err != nil {
		t.Fatal(err)
	}
	token, err := cases.Expand("ghp_{{github 36}}", t.Name())
	if err != nil {
		t.Fatal(err)
	}
	got, err := tool.Text("first\nπ " + token + " here\r\n" + token)
	if err != nil || got != "first\nπ [REDACTED] here\r\n[REDACTED]" {
		t.Fatalf("unexpected multiline output %q, err %v", got, err)
	}
}

func TestMaskGitleaks(t *testing.T) {
	// Repeated values inside one match, a second overlapping finding,
	// and an identical string outside either finding.
	got, err := maskGitleaks("abc key=abc/abc!", []report.Finding{
		{StartColumn: 13, Match: "abc!", Secret: "abc!"},
		{StartColumn: 5, Match: "key=abc/abc", Secret: "abc"},
	})
	if err != nil || got != "abc key=[REDACTED]/[REDACTED]" {
		t.Fatalf("got %q, err %v", got, err)
	}
	if _, err := maskGitleaks("abc foo", []report.Finding{{StartColumn: 5, Match: "abc", Secret: "abc"}}); err == nil {
		t.Fatal("mismatched location should be a grading error")
	}
}

func TestToolsSetupAndBasicCalls(t *testing.T) {
	tools, setupTime, err := Setup(Options{})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	want := slices.DeleteFunc(slices.Clone(AllToolNames), func(name string) bool { return name == "detect-secrets" })
	if len(tools) != len(want) {
		t.Fatalf("got %d tools, want %d: all but the one that needs a checkout", len(tools), len(want))
	}
	for i, name := range want {
		if tools[i].Name != name {
			t.Errorf("tools[%d].Name = %q, want %q", i, tools[i].Name, name)
		}
	}
	if _, err := SetupOne("nonexistent-tool", Options{}); err == nil {
		t.Errorf("SetupOne(nonexistent-tool) succeeded, want error")
	}

	clean := "service started on port 8080"
	for _, tool := range tools {
		if tool.Name == "" || tool.Module == "" || tool.Settings == "" || tool.Docs == "" {
			t.Errorf("tool %+v has empty metadata field", tool)
		}
		if tool.Text == nil {
			t.Errorf("tool %s has nil Text func", tool.Name)
			continue
		}
		if _, ok := setupTime[tool.Name]; !ok {
			t.Errorf("missing setup duration for %s", tool.Name)
		}
		got, err := tool.Text(clean)
		if err != nil {
			t.Errorf("%s.Text(clean) error: %v", tool.Name, err)
		}
		if got != clean {
			t.Errorf("%s.Text(clean) = %q, want %q", tool.Name, got, clean)
		}
		if tool.Name == "flare-redact" || tool.Name == "flare-redact-mask" || tool.Name == "redact" {
			if tool.Object == nil {
				t.Errorf("%s.Object should be non-nil", tool.Name)
			} else {
				obj := map[string]any{"note": "safe", "password": "secret-value-123"}
				res, err := tool.Object(obj)
				if err != nil {
					t.Errorf("%s.Object error: %v", tool.Name, err)
				}
				m, ok := res.(map[string]any)
				if !ok || m["note"] != "safe" || m["password"] == "secret-value-123" {
					t.Errorf("unexpected %s.Object result: %#v", tool.Name, res)
				}
				if (tool.Name == "redact" || tool.Name == "flare-redact-mask") && m["password"] != "[REDACTED]" {
					t.Errorf("%s.Object password = %#v, want %q", tool.Name, m["password"], "[REDACTED]")
				}
			}
		}
		if v := ModuleVersion(tool.Module); v == "" || v == "unknown" {
			t.Errorf("ModuleVersion(%q) = %q, want known version", tool.Module, v)
		}
	}
	if v := ModuleVersion("example.com/does-not-exist"); v != "unknown" {
		t.Errorf("ModuleVersion(nonexistent) = %q, want %q", v, "unknown")
	}
}
