package redact_test

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/skyhook-io/redact"
)

// Existing callers can compare a Lines value with its zero value.
var _ = redact.Lines{} == redact.Lines{}

func TestCustomRedactor(t *testing.T) {
	c := redact.Config{Fields: []string{"internal_ref"}, Patterns: map[string]string{"acme": "acme_[0-9]+"}}
	r, err := redact.New(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Fields[0] = "other"
	delete(c.Patterns, "acme")
	const in = "internal_ref=ok other=no\nacme_1234\n- name: internal_ref\n  value: abc"
	const want = "internal_ref=[REDACTED] other=no\n[REDACTED]\n- name: internal_ref\n  value: [REDACTED]"
	if redact.Contains(in) || !r.Contains(in) || r.Text(in) != want {
		t.Fatalf("built-ins %q custom %q", redact.Text(in), r.Text(in))
	}
	if out, err := r.Object(map[string]string{"internal_ref": "ok"}); err != nil || out.(map[string]string)["internal_ref"] != "[REDACTED]" {
		t.Fatalf("Object %v %v", out, err)
	}
	for range 4 {
		t.Run("concurrent", func(t *testing.T) {
			t.Parallel()
			if _, err := redact.New(redact.Config{Fields: []string{"other"}}); err != nil {
				t.Fatal(err)
			}
			rd := r.NewReader(iotest.OneByteReader(strings.NewReader(in)))
			if got, err := io.ReadAll(rd); err != nil || string(got) != want {
				t.Errorf("reader %q %v", got, err)
			}
			var dst strings.Builder
			w := r.NewWriter(&dst)
			for i := range len(in) {
				if _, err := w.Write([]byte{in[i]}); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil || dst.String() != want {
				t.Errorf("writer %q %v", dst.String(), err)
			}
			l := r.NewLines()
			lines := strings.Split(in, "\n")
			for i, s := range lines {
				lines[i] = l.Next(s)
			}
			if got := strings.Join(lines, "\n"); got != want {
				t.Errorf("lines: %q", got)
			}
		})
	}
}

func TestExplicitRulesMaskExamples(t *testing.T) {
	custom, err := redact.New(redact.Config{
		Fields:   []string{"api_key", "apiKey", "OPENAI_API_KEY"},
		Patterns: map[string]string{"example": "access-token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var defaults redact.Redactor
	known, err := defaults.WithSecrets("your_api_key", "process.env.TOKEN", "your_openai_api_key", "var.billing_key", "access-token", "$this->api_key")
	if err != nil {
		t.Fatal(err)
	}
	const input = `{"api_key":"your_api_key"}
$api_key = $this->api_key;
api_key=your_api_key
const apiKey = process.env.TOKEN;
OPENAI_API_KEY=your_openai_api_key
api_key = var.billing_key
Authorization: Bearer {access-token}`
	const want = `{"api_key":"[REDACTED]"}
$api_key = [REDACTED];
api_key=[REDACTED]
const apiKey = [REDACTED];
OPENAI_API_KEY=[REDACTED]
api_key = [REDACTED]
Authorization: Bearer {[REDACTED]}`
	if defaults.Contains(input) {
		t.Fatal("built-ins flagged a placeholder or environment lookup")
	}
	if got := custom.Text(input); got != want {
		t.Errorf("custom rules: %q", got)
	}
	if got := known.Text(input); got != want {
		t.Errorf("known values: %q", got)
	}
}
