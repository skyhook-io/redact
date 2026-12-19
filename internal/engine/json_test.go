package engine

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestDecodeValid(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want any
	}{
		{"null", "null", nil},
		{"bool_true", "true", true},
		{"bool_false", "false", false},
		{"string", `"hello"`, "hello"},
		{"int", "42", json.Number("42")},
		{"big_int", "90071992547409931234567890", json.Number("90071992547409931234567890")},
		{"float", "-1.25e+10", json.Number("-1.25e+10")},
		{"empty_object", "{}", map[string]any{}},
		{"empty_array", "[]", []any{}},
		{"nested", `{"a":[1,"x",null,true,{}]}`, map[string]any{
			"a": []any{json.Number("1"), "x", nil, true, map[string]any{}},
		}},
		{"trailing_whitespace", " \n\t{\"k\": 1}\r\n  ", map[string]any{"k": json.Number("1")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Decode([]byte(tc.in))
			if err != nil {
				t.Fatalf("Decode(%q) error = %v", tc.in, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Decode(%q) = %#v, want %#v", tc.in, got, tc.want)
			}
		})
	}
}

func TestDecodeStrictErrors(t *testing.T) {
	secret := "SUPERSECRETTOKENVALUE"
	tests := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"whitespace", "   \n\t  "},
		{"trailing_object", `{"a":1} {"b":2}`},
		{"trailing_scalar", `123 456`},
		{"trailing_garbage", `{"a":1} ` + secret},
		{"duplicate_key", `{"` + secret + `":1,"` + secret + `":2}`},
		{"duplicate_key_unicode", `{"a":1,"\u0061":2}`},
		{"duplicate_nested", `{"x":{"k":1,"k":2}}`},
		{"trailing_comma_obj", `{"a":1,}`},
		{"trailing_comma_arr", `[1,]`},
		{"unclosed_obj", `{"a":1`},
		{"unclosed_arr", `[1,2`},
		{"mismatched", `{"a":1]`},
		{"bad_token", secret},
		{"missing_value", `{"a":}`},
		{"leading_zero", `01`},
		{"bare_close_brace", `}`},
		{"bare_close_bracket", `]`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Decode([]byte(tc.in))
			if err == nil {
				t.Fatalf("Decode(%s) = %#v, want error", tc.name, got)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error %q leaked input content", err.Error())
			}
		})
	}
}

func TestDecodeStrictDepthLimit(t *testing.T) {
	okArr := strings.Repeat("[", maxDepth) + "1" + strings.Repeat("]", maxDepth)
	if _, err := Decode([]byte(okArr)); err != nil {
		t.Fatalf("depth %d array failed: %v", maxDepth, err)
	}
	tooDeepArr := strings.Repeat("[", maxDepth+1) + "1" + strings.Repeat("]", maxDepth+1)
	if _, err := Decode([]byte(tooDeepArr)); err == nil {
		t.Fatalf("depth %d array succeeded, want error", maxDepth+1)
	}

	okObj := strings.Repeat(`{"a":`, maxDepth) + "1" + strings.Repeat("}", maxDepth)
	if _, err := Decode([]byte(okObj)); err != nil {
		t.Fatalf("depth %d object failed: %v", maxDepth, err)
	}
	tooDeepObj := strings.Repeat(`{"a":`, maxDepth+1) + "1" + strings.Repeat("}", maxDepth+1)
	if _, err := Decode([]byte(tooDeepObj)); err == nil {
		t.Fatalf("depth %d object succeeded, want error", maxDepth+1)
	}
}

func TestEncodeNoHTMLEscapeAndIndent(t *testing.T) {
	v := map[string]any{
		"html": "<script>&</script>",
		"num":  json.Number("90071992547409931234567890"),
	}
	compact, err := Encode(v, "")
	if err != nil {
		t.Fatalf("Encode compact error: %v", err)
	}
	wantCompact := `{"html":"<script>&</script>","num":90071992547409931234567890}`
	if string(compact) != wantCompact {
		t.Errorf("compact = %q, want %q", compact, wantCompact)
	}

	indented, err := Encode(v, "  ")
	if err != nil {
		t.Fatalf("Encode indented error: %v", err)
	}
	wantIndented := "{\n  \"html\": \"<script>&</script>\",\n  \"num\": 90071992547409931234567890\n}"
	if string(indented) != wantIndented {
		t.Errorf("indented = %q, want %q", indented, wantIndented)
	}
}
