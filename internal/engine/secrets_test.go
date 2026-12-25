package engine

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestKnownValues(t *testing.T) {
	r, err := Rules{}.WithSecrets("abcdef", "abc", "bcdefghi", "ccc", "雪", "abcXdefY", "def", "012345", "demo-val")
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"abcdefghi":                   Marker,
		"abcXdefY":                    Marker,
		"ccccccccc":                   Marker,
		"雪雪":                          Marker,
		"abc\ndef":                    Marker + "\n" + Marker,
		"de\x1b[31mmo-val":            Marker,
		"prefix demo-val. demo-val":   "prefix " + Marker + ". " + Marker,
		"[REDACTED-0123456789abcdef]": "[REDACTED-0123456789abcdef]",
		"password=demo-val42":         "password=" + Marker,
	} {
		if got := r.Text(in); got != want {
			t.Errorf("%q got %q want %q", in, got, want)
		}
	}
	withID := Rules{IDs: NewIDKey()}
	r, err = withID.WithSecrets("12345678")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.Object(float64(12345678)); err != nil || got != r.Text("12345678") {
		t.Fatal(got, err)
	}
}

// Compare the union of all matching bytes against a simple exhaustive scan.
func TestKnownOverlap(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	word := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "abc"[rng.IntN(3)]
		}
		return string(b)
	}
	for range 200 {
		var values []string
		for range 20 {
			values = append(values, word(3+rng.IntN(8)))
		}
		r, err := Rules{}.WithSecrets(values...)
		if err != nil {
			t.Fatal(err)
		}
		s := word(256)
		var want []Finding
		for i := range len(s) {
			for _, v := range values {
				if strings.HasPrefix(s[i:], v) {
					want = append(want, Finding{Start: i, End: i + len(v)})
				}
			}
		}
		if got, expected := r.Text(s), r.render(s, want); got != expected {
			t.Fatalf("values=%q in=%q got %q want %q", values, s, got, expected)
		}
	}
}

func BenchmarkKnownValues(b *testing.B) {
	for _, n := range []int{0, 1, 10, 50, 100} {
		var values []string
		for i := range n {
			values = append(values, fmt.Sprintf("example-shared-%03d", i))
		}
		r, err := Rules{}.WithSecrets(values...)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(fmt.Sprintf("%d/setup", n), func(b *testing.B) {
			for b.Loop() {
				Rules{}.WithSecrets(values...)
			}
		})
		for _, tc := range []struct{ name, text string }{
			{"miss", "level=info request finished in 45ms, status=200"},
			{"hit", "request refused for example-shared-000 in 45ms"},
			{"prefix", strings.Repeat("example-shared-xyz ", 100)},
		} {
			b.Run(fmt.Sprintf("%d/%s", n, tc.name), func(b *testing.B) {
				b.SetBytes(int64(len(tc.text)))
				for b.Loop() {
					r.Text(tc.text)
				}
			})
		}
	}
	for _, n := range []int{4096, 16384, 65536} {
		r, err := Rules{}.WithSecrets(strings.Repeat("a", n))
		if err != nil {
			b.Fatal(err)
		}
		s := strings.Repeat("a", n*2)
		b.Run(fmt.Sprintf("overlap/%d", n), func(b *testing.B) {
			b.SetBytes(int64(len(s)))
			for b.Loop() {
				r.Text(s)
			}
		})
	}
}
