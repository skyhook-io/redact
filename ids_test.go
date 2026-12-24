package redact_test

import (
	"io"
	"regexp"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/skyhook-io/redact"
)

func TestIDs(t *testing.T) {
	c := redact.Config{Fields: []string{"internal_ref"}, Patterns: map[string]string{"app": "app_[0-9]+"}}
	r, err := redact.NewWithIDs(c)
	if err != nil {
		t.Fatal(err)
	}
	other, err := redact.NewWithIDs(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := redact.NewWithIDs(redact.Config{Fields: []string{"?"}}); err == nil {
		t.Fatal("accepted invalid config")
	}
	const secret = "app_123456"
	id := r.Text(secret)
	if !regexp.MustCompile(`^\[REDACTED-[0-9a-f]{16}\]$`).MatchString(id) || id == r.Text("app_654321") || id == other.Text(secret) {
		t.Fatalf("wrong ID scope: %q", id)
	}
	const input = "password=app_123456\ninternal_ref=app_123456\npostgres://user:app_123456@db/orders"
	want := strings.ReplaceAll(input, secret, id)
	if got := r.Text(input); got != want || !r.Contains(input) || r.Contains(got) || other.Contains(got) || redact.Contains(got) {
		t.Fatalf("redaction or repeat pass failed: %q", got)
	}
	if got := redact.Text("password=" + secret); got != "password=[REDACTED]" {
		t.Fatalf("changed default: %q", got)
	}
	lines := r.NewLines()
	lines.Next("password: |")
	if first, next := lines.Next("  hunter2"), lines.Next("  hunter2"); !strings.Contains(first, "[REDACTED-") || next != "[REDACTED]" {
		t.Fatalf("multiline value: %q, %q", first, next)
	}
	for range 4 {
		t.Run("shared", func(t *testing.T) {
			t.Parallel()
			obj := map[string]any{"kind": "Secret", "data": map[string]string{"db": secret}}
			got, err := r.Object(obj)
			if err != nil || got.(map[string]any)["data"].(map[string]string)["db"] != id {
				t.Fatalf("object: %v %v", got, err)
			}
			st := r.NewLines()
			for _, line := range strings.Split(input, "\n") {
				if got := st.Next(line); got != strings.ReplaceAll(line, secret, id) {
					t.Errorf("line: %s", got)
				}
			}
			p, err := io.ReadAll(r.NewReader(iotest.OneByteReader(strings.NewReader(input))))
			if err != nil || string(p) != want {
				t.Errorf("reader: %q %v", p, err)
			}
			var out strings.Builder
			w := r.NewWriter(&out)
			for i := range len(input) {
				if _, err := w.Write([]byte(input[i : i+1])); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil || out.String() != want {
				t.Errorf("writer: %q %v", out.String(), err)
			}
		})
	}
}
