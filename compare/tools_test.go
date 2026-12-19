package compare

import "testing"

func TestToolsSetupAndBasicCalls(t *testing.T) {
	tools, setupTime, err := Setup()
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if len(tools) != len(AllToolNames) {
		t.Fatalf("got %d tools, want %d", len(tools), len(AllToolNames))
	}
	for i, name := range AllToolNames {
		if tools[i].Name != name {
			t.Errorf("tools[%d].Name = %q, want %q", i, tools[i].Name, name)
		}
	}
	if _, err := SetupOne("nonexistent-tool"); err == nil {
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
