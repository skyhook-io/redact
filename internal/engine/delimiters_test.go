package engine

import (
	"fmt"
	"strings"
	"testing"
)

func TestDelimiterOffsets(t *testing.T) {
	// Known values can start or end with the escaped byte itself. The
	// outer color codes stay outside the ID's original byte range.
	const value = `\u0040abc\u003D`
	const input = "雪 \x1b[32m" + value + "\x1b[0m"
	r, err := (Rules{IDs: NewIDKey()}).WithSecrets("@abc=", `raw\u003dvalue`)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Text(input); got != strings.Replace(input, value, r.IDs.marker(value), 1) {
		t.Fatal(got)
	}
	if r.Diagnostic(input) != Marker {
		t.Fatal("known value visible in diagnostic")
	}
	if got := r.Text(`raw\u003dvalue`); got != r.IDs.marker(`raw\u003dvalue`) {
		t.Fatal("lost raw match")
	}
	if got := r.Text(`\\u0040abc\u003d`); got != `\\u0040abc\u003d` {
		t.Fatal("decoded literal backslash")
	}
	if got := r.Text(`\\\u0040abc\u003D`); got != `\\`+r.IDs.marker(value) {
		t.Fatal(got)
	}
}

func TestDelimiterLines(t *testing.T) {
	r := customRules(t, Config{Fields: []string{"internal_ref"}, Patterns: map[string]string{"raw": `ref_\\u003d[0-9]+`}})
	in := "header\r\n" + `internal_ref\u003dalpha ref_\u003d123` + "\r\n" + `postgres://app:pass\u003dword@db/shop`
	want := "header\r\n" + `internal_ref\u003d[REDACTED] [REDACTED]` + "\r\n" + `postgres://app:[REDACTED]@db/shop`
	if got := r.Text(in); got != want {
		t.Fatal(got)
	}
	l := Lines{Rules: r}
	var lines []string
	for line := range strings.SplitSeq(in, "\n") {
		lines = append(lines, l.Next(line))
	}
	if got := strings.Join(lines, "\n"); got != want {
		t.Fatal(got)
	}
	if got, err := r.Object(map[string]any{"msg": in}); err != nil || got.(map[string]any)["msg"] != want {
		t.Fatal(got, err)
	}
}

func TestEscapedDelimiterKeepsReplacementOrder(t *testing.T) {
	r, err := Rules{}.WithSecrets("123456")
	if err != nil {
		t.Fatal(err)
	}
	in := `{"password": 123456}` + "\n" + `password\u003dhunter2`
	want := `{"password": "[REDACTED]"}` + "\n" + `password\u003d[REDACTED]`
	if got := r.Text(in); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestEscapedURLAndQuery(t *testing.T) {
	for _, at := range []string{"@", `\u0040`} {
		in := `postgres://app:pass\u003dword` + at + `db/shop?password\u003dhunter2`
		want := `postgres://app:[REDACTED]` + at + `db/shop?password\u003d[REDACTED]`
		if got := Text(in); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func BenchmarkEscapedDelimiters(b *testing.B) {
	for name, fragment := range map[string]string{
		"quotes": `\"`, "cuts": `\u003d`, "lines": "password\\u003dhunter2\n",
	} {
		for _, n := range []int{5000, 50000, 100000} {
			b.Run(fmt.Sprintf("%s/%d", name, n), func(b *testing.B) {
				s := `"` + strings.Repeat(fragment, n) + ` url=postgres://app:hunter2\u0040db/shop`
				if got := Text(s); strings.Contains(got, "hunter2") {
					b.Fatal("expected password to be masked")
				}
				b.SetBytes(int64(len(s)))
				b.ReportAllocs()
				for b.Loop() {
					Text(s)
				}
			})
		}
	}
}
