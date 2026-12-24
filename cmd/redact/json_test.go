package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestJSONLines(t *testing.T) {
	const record = `{"password":"hunter2"}`
	const clean = "{\"password\":\"[REDACTED]\"}\n"
	const first = "9007199254740993\r\n"
	for _, tc := range []struct {
		input, flag string
		code        int
		want, diag  string
	}{
		{"", "", 0, "", ""},
		{first + record, "", 0, "9007199254740993\n" + clean, ""},
		{first + record + "\n", "--explain", 0, "2:password named-value\n", ""},
		{first + clean, "--check", 0, "", ""},
		{first + record, "--check", 1, "", ""},
		{record + "\n{hunter2", "--check", 2, "", "line 2"},
		{record + "\n \n" + record, "", 1, clean, "line 2"},
		{record + "\n{} {}", "--explain", 1, "1:password named-value\n", "line 2"},
		{`{"k":1,"k":2}`, "", 1, "", "line 1"},
		{record, "--json", 2, "", "choose"},
		{record, "-c=true", 2, "", "-c"},
		{`{"password":"` + strings.Repeat("sample", 20<<10) + `"}`, "", 0, clean, ""},
		{`{"data":{"key":"abc"},"kind":"Secret"}`, "--check", 1, "", ""},
	} {
		args := []string{"--jsonl"}
		if tc.flag != "" {
			args = append(args, tc.flag)
		}
		var out, errs bytes.Buffer
		code := run(args, strings.NewReader(tc.input), &out, &errs)
		if code != tc.code || out.String() != tc.want || !strings.Contains(errs.String(), tc.diag) ||
			(errs.Len() == 0) != (tc.diag == "") || strings.Contains(errs.String(), "hunter2") {
			t.Errorf("%v %.40q: exit %d, output %.100q, stderr %q", args, tc.input, code, out.String(), errs.String())
		}
	}
}

func TestJSONLinesIO(t *testing.T) {
	// Emit the first record before a later read fails. Discard the partial one.
	src := io.MultiReader(strings.NewReader("true\nfalse"), errReader{io.ErrUnexpectedEOF})
	var out bytes.Buffer
	if err := (configuration{}).runJSONLines(src, &out, modeRedact); !errors.Is(err, io.ErrUnexpectedEOF) || out.String() != "true\n" {
		t.Fatalf("read error: %v, output %q", err, out.String())
	}
	if err := (configuration{}).runJSONLines(strings.NewReader("true\n"), errWriter{io.ErrClosedPipe}, modeRedact); err == nil {
		t.Fatal("lost write error")
	}
}

func TestJSONCompactAndIndented(t *testing.T) {
	t.Run("compact_with_trailing_newline", func(t *testing.T) {
		in := "{\"password\":\"hunter2-prod\",\"host\":\"db.local\",\"id\":90071992547409931234567890,\"html\":\"<a>&</a>\"}\n"
		var out bytes.Buffer
		if err := (configuration{}).runJSON(strings.NewReader(in), &out, modeRedact); err != nil {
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
		if err := (configuration{}).runJSON(strings.NewReader(in), &out, modeRedact); err != nil {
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
	if err := (configuration{}).runJSON(strings.NewReader(in), &out, modeExplain); err != nil {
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
	if err := (configuration{}).runJSON(strings.NewReader(`{"host":"db.local","port":5432}`), &out, modeExplain); err != nil {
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
			err := (configuration{}).runJSON(strings.NewReader(tc.in), &out, mode)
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
		if err := (configuration{}).runJSON(failReader{}, &out, mode); err == nil {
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
