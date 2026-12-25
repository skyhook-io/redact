package redact_test

import (
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/skyhook-io/redact"
)

func TestWithSecrets(t *testing.T) {
	parent, err := redact.NewWithIDs(redact.Config{Fields: []string{"internal_ref"}})
	if err != nil {
		t.Fatal(err)
	}
	const value = "example-fig"
	child, err := parent.WithSecrets(value, value)
	if err != nil {
		t.Fatal(err)
	}
	r, err := child.WithSecrets("another-fig")
	if err != nil {
		t.Fatal(err)
	}
	if parent.Contains(value) || child.Contains("another-fig") || !r.Contains("another-fig") {
		t.Fatal("deriving a redactor changed its parent or lost values")
	}
	raw, err := json.Marshal(r)
	if err != nil || string(raw) != "{}" || strings.Contains(fmt.Sprintf("%v %+v %#v", r, r, r), value) {
		t.Fatal("redactor exposed a value")
	}
	marker := strings.TrimPrefix(parent.Text("internal_ref="+value), "internal_ref=")
	if !strings.HasPrefix(marker, "[REDACTED-") {
		t.Fatal(marker)
	}
	for range 4 {
		t.Run("shared", func(t *testing.T) {
			t.Parallel()
			if got := r.Text(value + " internal_ref=" + value + " password=" + value); got != marker+" internal_ref="+marker+" password="+marker {
				t.Error(got)
			}
			if got := r.NewLines().Next(value); got != marker {
				t.Error(got)
			}
			got, err := io.ReadAll(r.NewReader(iotest.OneByteReader(strings.NewReader(value))))
			if err != nil || string(got) != marker {
				t.Fatal(string(got), err)
			}
			var out strings.Builder
			w := r.NewWriter(&out)
			for _, part := range []string{"exam", "ple-fig\nexample-", "fig"} {
				if _, err := io.WriteString(w, part); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil || out.String() != marker+"\n"+marker {
				t.Fatal(out.String(), err)
			}
		})
	}
}

func TestWithSecretsLimits(t *testing.T) {
	var r redact.Redactor
	for _, v := range []string{"", "ab", "a\rb", "a\nb", "demo-\xff-bird", "REDACTED", "[REDACTED-0123456789abcdef]", strings.Repeat("x", 65537)} {
		if got, err := r.WithSecrets(v); err == nil || got != nil || len(v) > 3 && strings.Contains(err.Error(), v) {
			t.Errorf("rejected value of length %d: %v", len(v), err)
		}
	}
	for _, n := range []int{1, 100} {
		var values []string
		for i := range n {
			values = append(values, fmt.Sprintf("%03d", i))
		}
		if n == 1 {
			values[0] = strings.Repeat("a", 65536)
		}
		full, err := r.WithSecrets(values...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := full.WithSecrets(values...); err != nil {
			t.Fatal(err)
		}
		if _, err := full.WithSecrets("extra"); err == nil {
			t.Fatal("accepted too many bytes or values")
		}
	}
}

func TestWithSecretsObject(t *testing.T) {
	r, err := new(redact.Redactor).WithSecrets("bluebird", "12345678", "mango", "foo.+", `{"x":"raw-value"}`, "u0062i")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ in, want any }{
		{"prebluebirdpost", "pre[REDACTED]post"},
		{[]string{"bluebird", "BLUEBIRD", "foo.+", "foooo"}, []string{"[REDACTED]", "BLUEBIRD", "[REDACTED]", "foooo"}},
		{map[string]string{"password": "${mango:-x}"}, map[string]string{"password": "[REDACTED]"}},
		{map[string]any{"kind": "Secret", "data": map[string]any{"x": "${mango}"}}, map[string]any{"kind": "Secret", "data": map[string]any{"x": "[REDACTED]"}}},
		{[]any{float64(12345678), json.Number("123456789"), true, nil}, []any{"[REDACTED]", "[REDACTED]", true, nil}},
		{`{"x":"\u0062luebird"}`, `{"x":"[REDACTED]"}`},
		{`{"x":"blue\u0062ird"}`, "[REDACTED]"},
		{`{"msg":"bluebird\n","status":500}`, `{"msg":"[REDACTED]\n","status":500}`},
		{`{"blue\u0062ird":"ok"}`, "[REDACTED]"},
		{`{"x":"bluebird"}`, `{"x":"[REDACTED]"}`},
		{`{"password":"bluebird","status":500}`, `{"password":"[REDACTED]","status":500}`},
		{`{"x":"raw-value"}`, "[REDACTED]"},
	} {
		got, err := r.Object(tc.in)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%v: got %v, %v want %v", tc.in, got, err, tc.want)
		}
	}
	for _, input := range []any{map[string]string{"bluebird": "x"}, map[string]any{"nested": map[string]any{"prefixbluebird": 42}}} {
		if got, err := r.Object(input); got != nil || err == nil || strings.Contains(err.Error(), "bluebird") {
			t.Errorf("sensitive key: %v %v", got, err)
		}
	}
}
