package engine

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/skyhook-io/redact/internal/cases"
)

func TestPEMStreamEqualsText(t *testing.T) {
	b64, err := cases.Expand("{{base64 64}}", "pem-stream-1")
	if err != nil {
		t.Fatal(err)
	}
	b64Short, err := cases.Expand("{{base64 12}}==", "pem-stream-2")
	if err != nil {
		t.Fatal(err)
	}
	awsKey, err := cases.Expand("AKIA{{upper 16}}", "pem-stream-aws")
	if err != nil {
		t.Fatal(err)
	}
	longLine := strings.Repeat("x", 70*1024)

	inputs := []struct {
		name string
		text string
		want string
	}{
		{
			name: "plain block no trailing newline",
			text: "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----",
			want: "[REDACTED]\n",
		},
		{
			name: "plain block with trailing newline",
			text: "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n",
			want: "[REDACTED]\n",
		},
		{
			name: "diff minus prefix",
			text: "- -----BEGIN PRIVATE KEY-----\n- " + b64 + "\n- -----END PRIVATE KEY-----\nafter\n",
			want: "- [REDACTED]\nafter\n",
		},
		{
			name: "unified diff minus touching dashes",
			text: "------BEGIN PRIVATE KEY-----\n-" + b64 + "\n------END PRIVATE KEY-----\nafter\n",
			want: "-[REDACTED]\nafter\n",
		},
		{
			name: "quote pipe prefix",
			text: "| -----BEGIN PRIVATE KEY-----\n| " + b64 + "\n| -----END PRIVATE KEY-----\nafter\n",
			want: "| [REDACTED]\nafter\n",
		},
		{
			name: "end line followed by another secret",
			text: "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\", " + awsKey + "\n",
			want: "[REDACTED]\n\", [REDACTED]\n",
		},
		{
			name: "back to back begin lines",
			text: "-----BEGIN PRIVATE KEY-----\n-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\nok\n",
			want: "[REDACTED]\n[REDACTED]\nok\n",
		},
		{
			name: "log prefixed with Proc-Type and blank",
			text: "2026-01-01 pod -----BEGIN RSA PRIVATE KEY-----\n" +
				"2026-01-01 pod Proc-Type: 4,ENCRYPTED\n" +
				"2026-01-01 pod DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n" +
				"2026-01-01 pod \n" +
				"2026-01-01 pod " + b64 + "\n" +
				"2026-01-01 pod " + b64Short + "\n" +
				"2026-01-01 pod -----END RSA PRIVATE KEY-----\n" +
				"2026-01-01 pod ready\n",
			want: "2026-01-01 pod [REDACTED]\n" +
				"2026-01-01 pod [REDACTED]\n" +
				"2026-01-01 pod [REDACTED]\n" +
				"2026-01-01 pod \n" +
				"2026-01-01 pod [REDACTED]\n" +
				"2026-01-01 pod [REDACTED]\n" +
				"2026-01-01 pod [REDACTED]\n" +
				"2026-01-01 pod ready\n",
		},
		{
			name: "cut off, then a lone short word, which may be its last line",
			text: "-----BEGIN PRIVATE KEY-----\n" + b64 + "\ndone\nnext line\n",
			want: "[REDACTED]\nnext line\n",
		},
		{
			name: "long line over 64KB before and after block",
			text: longLine + "\n-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n" + longLine,
			want: longLine + "\n[REDACTED]\n" + longLine,
		},
		{
			name: "two keys in one stream",
			text: "a\n-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\nb\n-----BEGIN EC PRIVATE KEY-----\n" + b64 + "\n-----END EC PRIVATE KEY-----\nc\n",
			want: "a\n[REDACTED]\nb\n[REDACTED]\nc\n",
		},
	}

	for _, tc := range inputs {
		t.Run(tc.name, func(t *testing.T) {
			gotText := Text(tc.text)
			if gotText != tc.want {
				t.Fatalf("Text mismatch\ngot:  %q\nwant: %q", gotText, tc.want)
			}
			gotStream := stream(tc.text)
			if gotStream != gotText {
				t.Fatalf("Stream != Text\nstream: %q\ntext:   %q", gotStream, gotText)
			}
			if again := Text(gotText); again != gotText {
				t.Fatalf("not idempotent: %q -> %q", gotText, again)
			}
		})
	}
}

func TestPEMInlineEdgeCases(t *testing.T) {
	b64, err := cases.Expand("{{base64 40}}", "pem-inline-1")
	if err != nil {
		t.Fatal(err)
	}
	shortTail, err := cases.Expand("{{base64 8}}", "pem-inline-2")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "cut off json with short tail after escaped newline",
			input: `{"k":"-----BEGIN PRIVATE KEY-----\n` + b64 + `\n` + shortTail + `","after":"ok"}`,
			want:  `{"k":"[REDACTED]","after":"ok"}`,
		},
		{
			name:  "overlong label over 60 bytes ignored",
			input: "-----BEGIN " + strings.Repeat("A", 55) + " PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----",
			want:  "-----BEGIN " + strings.Repeat("A", 55) + " PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----",
		},
		{
			name:  "uppercase prose between begin and end kept",
			input: "See -----BEGIN PRIVATE KEY----- OR -----END PRIVATE KEY----- in docs",
			want:  "See -----BEGIN PRIVATE KEY----- OR -----END PRIVATE KEY----- in docs",
		},
		{
			name:  "inline no separator cut off",
			input: "-----BEGIN PRIVATE KEY-----" + b64 + " trailing",
			want:  "[REDACTED] trailing",
		},
		{
			name:  "two inline keys on one line",
			input: `a="-----BEGIN PRIVATE KEY-----\n` + b64 + `\n-----END PRIVATE KEY-----" b="-----BEGIN EC PRIVATE KEY-----\n` + b64 + `\n-----END EC PRIVATE KEY-----"`,
			want:  `a="[REDACTED]" b="[REDACTED]"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Text(tc.input); got != tc.want {
				t.Fatalf("Text mismatch\ngot:  %q\nwant: %q", got, tc.want)
			}
			if got := stream(tc.input); got != tc.want {
				t.Fatalf("Stream mismatch\ngot:  %q\nwant: %q", got, tc.want)
			}
		})
	}
}

func TestPEMZeroAllocsOnClean(t *testing.T) {
	_ = Text("-----BEGIN PRIVATE KEY-----")
	b64, err := cases.Expand("{{base64 64}}", "pem-clean")
	if err != nil {
		t.Fatal(err)
	}
	clean := []string{
		"expected -----BEGIN PRIVATE KEY----- at the start",
		"-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n",
		"-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n",
	}
	for _, s := range clean {
		allocs := testing.AllocsPerRun(50, func() {
			if got := Text(s); got != s {
				t.Fatalf("clean PEM text modified: %q -> %q", s, got)
			}
		})
		if allocs != 0 {
			t.Errorf("Text(%q) allocated %v times, want 0", s, allocs)
		}
	}
}

// TestEncodedKeyOverLines checks a private key in base64 that is wrapped, as
// base64 and openssl write it, with either kind of line break.
func TestEncodedKeyOverLines(t *testing.T) {
	key := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n", 20) + "-----END PRIVATE KEY-----\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(key))
	for _, eol := range []string{"\n", "\r\n"} {
		var b strings.Builder
		for s := encoded; s != ""; s = s[min(64, len(s)):] {
			b.WriteString(s[:min(64, len(s))] + eol)
		}
		if got := Text(b.String() + "done" + eol); got != Marker+eol+"done"+eol {
			t.Errorf("with %q: got %q", eol, got)
		}
	}
}
