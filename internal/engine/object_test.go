package engine

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/skyhook-io/redact/internal/cases"
)

func loadObjectCases(t *testing.T) []cases.Object {
	t.Helper()
	all, err := cases.LoadObjects(os.DirFS(filepath.Join("..", "..")), "testdata/objects")
	if err != nil {
		t.Fatalf("LoadObjects: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("LoadObjects returned no cases")
	}
	return all
}

func TestObjectCases(t *testing.T) {
	for _, tc := range loadObjectCases(t) {
		t.Run(tc.Name, func(t *testing.T) {
			in, err := Decode(tc.Input)
			if err != nil {
				t.Fatalf("decode input: %v", err)
			}
			inCopy, err := Decode(tc.Input)
			if err != nil {
				t.Fatalf("decode input copy: %v", err)
			}
			want, err := Decode(tc.Want)
			if err != nil {
				t.Fatalf("decode want: %v", err)
			}

			got, err := Object(in)
			if err != nil {
				t.Fatalf("Object error: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				gotJSON, _ := Encode(got, "  ")
				wantJSON, _ := Encode(want, "  ")
				t.Fatalf("mismatch:\ngot:\n%s\nwant:\n%s", gotJSON, wantJSON)
			}

			assertSameShape(t, inCopy, got)
			assertHarmlessEqual(t, inCopy, want, got)

			// Idempotency.
			got2, err := Object(got)
			if err != nil {
				t.Fatalf("second Object error: %v", err)
			}
			if !reflect.DeepEqual(got2, got) {
				t.Fatalf("not idempotent:\nfirst:  %#v\nsecond: %#v", got, got2)
			}

			// Valid JSON output.
			enc, err := Encode(got, "")
			if err != nil {
				t.Fatalf("Encode(got): %v", err)
			}
			if _, err := Decode(enc); err != nil {
				t.Fatalf("Decode(Encode(got)): %v", err)
			}

			// Mutating output must not affect input.
			mutateContainers(got)
			if !reflect.DeepEqual(in, inCopy) {
				t.Fatalf("input was mutated or shared storage with output")
			}

			// FindObject must succeed and report findings iff something changed.
			findings, err := FindObject(inCopy)
			if err != nil {
				t.Fatalf("FindObject error: %v", err)
			}
			changed := !reflect.DeepEqual(inCopy, want)
			if changed && len(findings) == 0 {
				t.Errorf("FindObject returned no findings for modified object")
			}
			if !changed && len(findings) != 0 {
				t.Errorf("FindObject returned unexpected findings %v for unchanged object", findings)
			}
		})
	}
}

func TestObjectAllSupportedTypesAndNoSharing(t *testing.T) {
	in := map[string]any{
		"nil":      nil,
		"bool":     true,
		"int":      int(-1),
		"int8":     int8(-8),
		"int16":    int16(-16),
		"int32":    int32(-32),
		"int64":    int64(-64),
		"uint":     uint(1),
		"uint8":    uint8(8),
		"uint16":   uint16(16),
		"uint32":   uint32(32),
		"uint64":   uint64(64),
		"uintptr":  uintptr(99),
		"float32":  float32(1.5),
		"float64":  float64(2.5),
		"number":   json.Number("90071992547409931234567890"),
		"password": int64(12345),
		"strMap":   map[string]string{"host": "db.local", "password": "hunter2-prod"},
		"strSlice": []string{"--password", "hunter2-arg", "--host", "db.local"},
		"mapSlice": []map[string]any{{"name": "DB_PASSWORD", "value": "hunter2-env"}},
		"nilMap":   map[string]any(nil),
		"emptyMap": map[string]any{},
		"nilSlice": []any(nil),
		"nilStrM":  map[string]string(nil),
		"nilStrS":  []string(nil),
		"nilMapS":  []map[string]any(nil),
	}

	gotAny, err := Object(in)
	if err != nil {
		t.Fatalf("Object error: %v", err)
	}
	got := gotAny.(map[string]any)

	if got["password"] != Marker {
		t.Errorf("hidden number = %#v, want %q", got["password"], Marker)
	}
	if _, ok := got["strMap"].(map[string]string); !ok {
		t.Errorf("strMap type = %T, want map[string]string", got["strMap"])
	}
	if got["strMap"].(map[string]string)["password"] != Marker {
		t.Errorf("strMap[password] = %q, want %q", got["strMap"].(map[string]string)["password"], Marker)
	}
	if _, ok := got["strSlice"].([]string); !ok {
		t.Errorf("strSlice type = %T, want []string", got["strSlice"])
	}
	if got["strSlice"].([]string)[1] != Marker {
		t.Errorf("strSlice[1] = %q, want %q", got["strSlice"].([]string)[1], Marker)
	}
	if _, ok := got["mapSlice"].([]map[string]any); !ok {
		t.Errorf("mapSlice type = %T, want []map[string]any", got["mapSlice"])
	}
	if got["mapSlice"].([]map[string]any)[0]["value"] != Marker {
		t.Errorf("mapSlice[0][value] = %#v, want %q", got["mapSlice"].([]map[string]any)[0]["value"], Marker)
	}
	if got["nilMap"].(map[string]any) != nil {
		t.Errorf("nilMap should remain nil")
	}
	if got["emptyMap"].(map[string]any) == nil {
		t.Errorf("emptyMap should remain non-nil")
	}
	if got["nilSlice"].([]any) != nil {
		t.Errorf("nilSlice should remain nil")
	}
	if got["nilStrM"].(map[string]string) != nil {
		t.Errorf("nilStrM should remain nil")
	}
	if got["nilStrS"].([]string) != nil {
		t.Errorf("nilStrS should remain nil")
	}
	if got["nilMapS"].([]map[string]any) != nil {
		t.Errorf("nilMapS should remain nil")
	}

	// Mutate every container in output and ensure input is untouched.
	got["strMap"].(map[string]string)["host"] = "mutated"
	got["strSlice"].([]string)[3] = "mutated"
	got["mapSlice"].([]map[string]any)[0]["name"] = "mutated"
	got["emptyMap"].(map[string]any)["added"] = 1
	got["host"] = "added"

	if in["strMap"].(map[string]string)["host"] != "db.local" {
		t.Error("strMap shared storage with input")
	}
	if in["strSlice"].([]string)[3] != "db.local" {
		t.Error("strSlice shared storage with input")
	}
	if in["mapSlice"].([]map[string]any)[0]["name"] != "DB_PASSWORD" {
		t.Error("mapSlice shared storage with input")
	}
	if len(in["emptyMap"].(map[string]any)) != 0 {
		t.Error("emptyMap shared storage with input")
	}
	if _, exists := in["host"]; exists {
		t.Error("root map shared storage with input")
	}
}

func TestObjectErrors(t *testing.T) {
	type customSecret struct{ Raw string }
	type namedString string
	strVal := "secret-pointer-value"

	tests := []struct {
		name         string
		in           any
		wantContains []string
		forbid       string
	}{
		{
			name: "struct_at_path",
			in: map[string]any{
				"items": []any{
					map[string]any{"spec": customSecret{Raw: "TOPSECRET"}},
				},
			},
			wantContains: []string{"unsupported type", "customSecret", "at items[0].spec"},
			forbid:       "TOPSECRET",
		},
		{
			name:         "bytes_at_root",
			in:           []byte("TOPSECRET"),
			wantContains: []string{"unsupported type", "[]uint8"},
			forbid:       "TOPSECRET",
		},
		{
			name:         "pointer",
			in:           map[string]any{"p": &strVal},
			wantContains: []string{"unsupported type", "*string", "at p"},
			forbid:       strVal,
		},
		{
			name:         "named_string",
			in:           map[string]any{"data": map[string]any{"tls.key": namedString("TOPSECRET")}},
			wantContains: []string{"unsupported type", "namedString", `at data["tls.key"]`},
			forbid:       "TOPSECRET",
		},
		{
			name:         "nan_float64_under_password",
			in:           map[string]any{"password": math.NaN()},
			wantContains: []string{"float64", "at password"},
		},
		{
			name:         "inf_float64",
			in:           map[string]any{"x": math.Inf(1)},
			wantContains: []string{"float64", "at x"},
		},
		{
			name:         "nan_float32",
			in:           map[string]any{"x": float32(math.NaN())},
			wantContains: []string{"float32", "at x"},
		},
		{
			name:         "inf_float32",
			in:           map[string]any{"x": float32(math.Inf(-1))},
			wantContains: []string{"float32", "at x"},
		},
		{
			name:         "malformed_json_number_text",
			in:           map[string]any{"n": json.Number("TOPSECRET")},
			wantContains: []string{"json.Number", "at n"},
			forbid:       "TOPSECRET",
		},
		{
			name:         "malformed_json_number_leading_zero",
			in:           map[string]any{"n": json.Number("01")},
			wantContains: []string{"json.Number", "at n"},
		},
		{
			name:         "malformed_json_number_empty",
			in:           json.Number(""),
			wantContains: []string{"json.Number"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Object(tc.in)
			if err == nil {
				t.Fatalf("Object = %#v, want error", got)
			}
			if got != nil {
				t.Errorf("Object returned non-nil value %#v with error", got)
			}
			msg := err.Error()
			for _, sub := range tc.wantContains {
				if !strings.Contains(msg, sub) {
					t.Errorf("error %q missing %q", msg, sub)
				}
			}
			if tc.forbid != "" && strings.Contains(msg, tc.forbid) {
				t.Errorf("error %q leaked value %q", msg, tc.forbid)
			}
			if _, ferr := FindObject(tc.in); ferr == nil {
				t.Errorf("FindObject succeeded, want error matching Object")
			}
		})
	}
}

func TestObjectDepthAndCycles(t *testing.T) {
	// Exactly maxDepth nested slices should succeed.
	var okVal any = "leaf"
	for range maxDepth {
		okVal = []any{okVal}
	}
	if _, err := Object(okVal); err != nil {
		t.Fatalf("depth %d failed: %v", maxDepth, err)
	}

	// maxDepth+1 nested slices must fail.
	tooDeep := []any{okVal}
	if _, err := Object(tooDeep); err == nil {
		t.Fatalf("depth %d succeeded, want error", maxDepth+1)
	}

	// Cyclic map must fail cleanly without panicking.
	cycleMap := map[string]any{}
	cycleMap["self"] = cycleMap
	if _, err := Object(cycleMap); err == nil {
		t.Fatal("cyclic map succeeded, want depth error")
	}

	// Cyclic slice must fail cleanly without panicking.
	cycleSlice := make([]any, 1)
	cycleSlice[0] = cycleSlice
	if _, err := Object(cycleSlice); err == nil {
		t.Fatal("cyclic slice succeeded, want depth error")
	}
}

func TestFindObjectRulesAndPaths(t *testing.T) {
	obj := map[string]any{
		"apiVersion": "v1",
		"kind":       "List",
		"items": []any{
			map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"data":       map[string]any{"tls.key": "c2VjcmV0"},
			},
			map[string]any{
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"env": []any{
								map[string]any{"name": "LOG_LEVEL", "value": "info"},
								map[string]any{"name": "DB_PASSWORD", "value": "hunter2-prod"},
							},
							"args": []string{"--token", "hunter2-tok"},
						},
					},
				},
			},
			map[string]any{
				"passwords": map[string]any{
					"admin":      "hunter2-admin",
					"secretName": "kept-ref",
					"count":      3,
				},
				"embedded": `{"apiKey":"hunter2-embedded"}`,
			},
		},
	}

	got, err := FindObject(obj)
	if err != nil {
		t.Fatalf("FindObject error: %v", err)
	}
	want := []ObjectFinding{
		{Path: `items[0].data["tls.key"]`, Rule: "kubernetes-secret"},
		{Path: `items[1].spec.containers[0].args[1]`, Rule: "named-value"},
		{Path: `items[1].spec.containers[0].env[1].value`, Rule: "named-value"},
		{Path: `items[2].embedded.apiKey`, Rule: "named-value"},
		{Path: `items[2].passwords.admin`, Rule: "named-value"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FindObject:\ngot:  %#v\nwant: %#v", got, want)
	}
}

func TestTextObjectCasesValidJSON(t *testing.T) {
	root := os.DirFS(filepath.Join("..", ".."))
	all, err := cases.LoadObjects(root, "testdata/objects")
	if err != nil {
		t.Fatalf("LoadObjects(all): %v", err)
	}
	for _, tc := range all {
		if _, err := Decode(tc.Input); err != nil {
			t.Errorf("%s: invalid input JSON: %v", tc.Name, err)
		}
		if _, err := Decode(tc.Want); err != nil {
			t.Errorf("%s: invalid want JSON: %v", tc.Name, err)
		}
	}
}

func TestObjectKeepsDeepEmbeddedJSON(t *testing.T) {
	// Smoke check that deeply nested embedded JSON too deep falls back to text
	// rather than failing Object.
	tooDeepJSON := strings.Repeat("[", maxDepth+5) + "1" + strings.Repeat("]", maxDepth+5)
	in := map[string]any{"raw": tooDeepJSON}
	got, err := Object(in)
	if err != nil {
		t.Fatalf("Object on too-deep embedded JSON failed: %v", err)
	}
	if got.(map[string]any)["raw"] != tooDeepJSON {
		t.Errorf("too-deep embedded JSON was altered unexpectedly")
	}
}

func TestFlagSequences(t *testing.T) {
	in := []string{"--password", "--token", "hunter2-tok", "--password", "hunter2-pw", "-token", "hunter2-t2", "--secret", "ref-name"}
	gotAny, err := Object(in)
	if err != nil {
		t.Fatalf("Object error: %v", err)
	}
	want := []string{"--password", "--token", Marker, "--password", Marker, "-token", Marker, "--secret", "ref-name"}
	if !reflect.DeepEqual(gotAny, want) {
		t.Fatalf("got %v, want %v", gotAny, want)
	}
}

func FuzzObject(f *testing.F) {
	seeds := []string{
		`null`,
		`true`,
		`123`,
		`"hello"`,
		`{"password":"hunter2-prod","host":"db.local"}`,
		`{"apiVersion":"v1","kind":"Secret","data":{"tls.key":"c2VjcmV0"}}`,
		`{"apiVersion":"v1","kind":"SecretList","items":[{"data":{"k":"v"}}]}`,
		`{"env":[{"name":"DB_PASSWORD","value":"hunter2"}],"args":["--token","hunter2"]}`,
		`{"outer":"{\"inner\":\"{\\\"password\\\":\\\"hunter2\\\"}\"}"}`,
		`{"dup":"{\"password\":\"a\",\"password\":\"b\"}"}`,
		`{"passwords":{"admin":"hunter2","secretName":"ref","count":3}}`,
		`{"big":90071992547409931234567890}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		in, err := Decode(data)
		if err != nil {
			return
		}
		inCopy, err := Decode(data)
		if err != nil {
			t.Fatalf("second DecodeStrict failed: %v", err)
		}

		out, err := Object(in)
		if err != nil {
			t.Fatalf("Object failed on DecodeStrict value: %v", err)
		}
		if _, err := FindObject(in); err != nil {
			t.Fatalf("FindObject failed on DecodeStrict value: %v", err)
		}

		assertSameShape(t, inCopy, out)

		out2, err := Object(out)
		if err != nil {
			t.Fatalf("second Object failed: %v", err)
		}
		if !reflect.DeepEqual(out2, out) {
			t.Fatalf("Object not idempotent")
		}

		enc, err := Encode(out, "")
		if err != nil {
			t.Fatalf("Encode failed: %v", err)
		}
		if _, err := Decode(enc); err != nil {
			t.Fatalf("Decode(Encode(out)) failed: %v", err)
		}

		if !reflect.DeepEqual(in, inCopy) {
			t.Fatalf("Object mutated its input")
		}
	})
}

func assertSameShape(t *testing.T, in, out any) {
	t.Helper()
	switch a := in.(type) {
	case map[string]any:
		b, ok := out.(map[string]any)
		if !ok {
			t.Fatalf("expected map[string]any, got %T", out)
		}
		if len(a) != len(b) {
			t.Fatalf("map len %d != %d", len(b), len(a))
		}
		for k, av := range a {
			bv, exists := b[k]
			if !exists {
				t.Fatalf("missing key %q", k)
			}
			assertSameShape(t, av, bv)
		}
	case []any:
		b, ok := out.([]any)
		if !ok {
			t.Fatalf("expected []any, got %T", out)
		}
		if len(a) != len(b) {
			t.Fatalf("slice len %d != %d", len(b), len(a))
		}
		for i := range a {
			assertSameShape(t, a[i], b[i])
		}
	case nil:
		if out != nil {
			t.Fatalf("nil changed to %T", out)
		}
	case bool:
		if _, ok := out.(bool); !ok {
			t.Fatalf("bool changed to %T", out)
		}
	case string:
		if _, ok := out.(string); !ok {
			t.Fatalf("string changed to %T", out)
		}
	case json.Number:
		switch bv := out.(type) {
		case json.Number:
		case string:
			if bv != Marker {
				t.Fatalf("number changed to non-marker string %q", bv)
			}
		default:
			t.Fatalf("number changed to %T", out)
		}
	}
}

func assertHarmlessEqual(t *testing.T, in, want, got any) {
	t.Helper()
	switch a := in.(type) {
	case map[string]any:
		w := want.(map[string]any)
		g := got.(map[string]any)
		for k := range a {
			assertHarmlessEqual(t, a[k], w[k], g[k])
		}
	case []any:
		w := want.([]any)
		g := got.([]any)
		for i := range a {
			assertHarmlessEqual(t, a[i], w[i], g[i])
		}
	default:
		if reflect.DeepEqual(in, want) && !reflect.DeepEqual(got, in) {
			t.Errorf("harmless value changed: got %#v, want %#v", got, in)
		}
	}
}

func mutateContainers(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			mutateContainers(val)
			x[k] = "MUTATED"
		}
		x["__added__"] = "MUTATED"
	case []any:
		for i, val := range x {
			mutateContainers(val)
			x[i] = "MUTATED"
		}
	}
}
