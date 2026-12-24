package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestJSONCompactAndIndented(t *testing.T) {
	t.Run("compact_with_trailing_newline", func(t *testing.T) {
		in := "{\"password\":\"hunter2-prod\",\"host\":\"db.local\",\"id\":90071992547409931234567890,\"html\":\"<a>&</a>\"}\n"
		var out bytes.Buffer
		if err := runJSON(strings.NewReader(in), &out, modeRedact); err != nil {
			t.Fatalf("Run error: %v", err)
		}
		want := "{\"host\":\"db.local\",\"html\":\"<a>&</a>\",\"id\":90071992547409931234567890,\"password\":\"[REDACTED]\"}\n"
		if out.String() != want {
			t.Errorf("got:\n%s\nwant:\n%s", out.String(), want)
		}
	})

	t.Run("indented_when_linebreak_between_tokens", func(t *testing.T) {
		in := "{\n  \"password\": \"hunter2-prod\",\n  \"host\": \"db.local\"\n}\n"
		var out bytes.Buffer
		if err := runJSON(strings.NewReader(in), &out, modeRedact); err != nil {
			t.Fatalf("Run error: %v", err)
		}
		want := "{\n  \"host\": \"db.local\",\n  \"password\": \"[REDACTED]\"\n}\n"
		if out.String() != want {
			t.Errorf("got:\n%s\nwant:\n%s", out.String(), want)
		}
	})
}

func TestJSONExplain(t *testing.T) {
	in := `{
		"apiVersion": "v1",
		"kind": "List",
		"items": [
			{
				"apiVersion": "v1",
				"kind": "Secret",
				"data": {"tls.key": "c2VjcmV0"}
			},
			{
				"env": [{"name": "DB_PASSWORD", "value": "hunter2-prod"}],
				"apiKey": "hunter2-key"
			}
		]
	}`
	var out bytes.Buffer
	if err := runJSON(strings.NewReader(in), &out, modeExplain); err != nil {
		t.Fatalf("Run explain error: %v", err)
	}
	want := strings.Join([]string{
		`items[0].data["tls.key"] kubernetes-secret`,
		`items[1].apiKey named-value`,
		`items[1].env[0].value named-value`,
		"",
	}, "\n")
	if out.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestJSONExplainEmpty(t *testing.T) {
	var out bytes.Buffer
	if err := runJSON(strings.NewReader(`{"host":"db.local","port":5432}`), &out, modeExplain); err != nil {
		t.Fatalf("Run explain error: %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("expected empty output, got %q", out.String())
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestJSONErrorsWriteNothing(t *testing.T) {
	secret := "MYSECRETVALUE12345"
	inputs := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"invalid_json", "{" + secret},
		{"duplicate_keys", `{"a":1,"a":2}`},
		{"trailing_data", `{"a":1} {"b":2}`},
		{"too_deep", strings.Repeat("[", 1001) + strings.Repeat("]", 1001)},
	}
	for _, mode := range []outputMode{modeRedact, modeExplain, modeCheck} {
		for _, tc := range inputs {
			var out bytes.Buffer
			err := runJSON(strings.NewReader(tc.in), &out, mode)
			if err == nil {
				t.Errorf("%s (mode=%v): want error, got nil", tc.name, mode)
			}
			if out.Len() != 0 {
				t.Errorf("%s (mode=%v): wrote %q on error", tc.name, mode, out.String())
			}
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error %q leaked secret", tc.name, err.Error())
			}
		}
		var out bytes.Buffer
		if err := runJSON(failReader{}, &out, mode); err == nil {
			t.Errorf("read error (mode=%v): want error", mode)
		}
		if out.Len() != 0 {
			t.Errorf("read error (mode=%v): wrote %q", mode, out.String())
		}
	}
}

func TestRunJSONFlag(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := run([]string{"--json"}, strings.NewReader(`{"password":"hunter2-prod","host":"db.local"}`+"\n"), &out, &errOut)
		if code != 0 {
			t.Fatalf("exit %d, stderr=%q", code, errOut.String())
		}
		if errOut.Len() != 0 {
			t.Fatalf("unexpected stderr: %q", errOut.String())
		}
		want := `{"host":"db.local","password":"[REDACTED]"}` + "\n"
		if out.String() != want {
			t.Errorf("got %q, want %q", out.String(), want)
		}
	})

	t.Run("broken", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := run([]string{"--json"}, strings.NewReader(`{"password":"hunter2-prod"`), &out, &errOut)
		if code != 1 {
			t.Fatalf("exit %d, want 1", code)
		}
		if out.Len() != 0 {
			t.Errorf("expected empty stdout on error, got %q", out.String())
		}
		if errOut.Len() == 0 {
			t.Errorf("expected error message on stderr")
		}
		if strings.Contains(errOut.String(), "hunter2-prod") {
			t.Errorf("stderr leaked secret: %q", errOut.String())
		}
	})
}
