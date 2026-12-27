package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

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

func TestObjectPublicKeys(t *testing.T) {
	key := "FLWPUBK_TEST-" + strings.Repeat("a", 32) + "-X"
	const peer = "ALICE_zero_secp112r2_PUB"
	in := map[string]any{
		"apiKey": key, "PeerKey": peer, "password": key,
		"config":   map[string]string{"API_KEY": key, "PeerKey": peer, "PrivateKey": peer},
		"default":  map[string]string{"apiKey": "${KEY:-" + key + "}"},
		"manifest": map[string]any{"kind": "Secret", "stringData": map[string]string{"apiKey": key, "PeerKey": peer}},
	}
	want := map[string]any{
		"apiKey": key, "PeerKey": peer, "password": Marker,
		"config":   map[string]string{"API_KEY": key, "PeerKey": peer, "PrivateKey": Marker},
		"default":  map[string]string{"apiKey": "${KEY:-" + Marker + "}"},
		"manifest": map[string]any{"kind": "Secret", "stringData": map[string]string{"apiKey": Marker, "PeerKey": Marker}},
	}
	if got, err := Object(in); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, %v, want %#v", got, err, want)
	}
	if findings, err := FindObject(in); err != nil || len(findings) != 5 {
		t.Fatalf("got %v, %v, want five findings", findings, err)
	}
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
	for k, v := range in {
		if k != "password" && (v == nil || v == true || isNumber(v)) && got[k] != v {
			t.Errorf("%s = %#v, want %#v", k, got[k], v)
		}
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
		`{"a":"Bearer token=demo42","HEROKU_KEY":"aB3xK9mZ2qP8"}`,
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
		// TestCases checks that nothing changes for text as it really occurs. In
		// a pile such as pass=[pass=x the marker can grow, and in 'a''b'c' it
		// moves to where a word ends.
		if !bytes.ContainsAny(data, `'\\`) && !hidesMore(out, out2) {
			t.Fatalf("a second pass changes more than it hides: %#v, then %#v", out, out2)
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

func TestObjectCommandArgsFlags(t *testing.T) {
	const opaque = "rJ7qW3kL0mn56fTA8zcDhUjPR7cT2XdYfV2MGz6s"
	tests := []struct {
		name string
		in   map[string]any
		want map[string]any
	}{
		{
			name: "bearer_and_auth_flags",
			in:   map[string]any{"command": []any{"tool", "--bearer"}, "args": []any{opaque, "--auth", opaque, "--auth", "basic"}},
			want: map[string]any{"command": []any{"tool", "--bearer"}, "args": []any{Marker, "--auth", Marker, "--auth", "basic"}},
		},
		{
			name: "weak_flag_controls",
			in:   map[string]any{"args": []string{"--bearer", opaque, "--key", opaque, "--bearer", "--verbose"}},
			want: map[string]any{"args": []string{"--bearer", Marker, "--key", opaque, "--bearer", "--verbose"}},
		},
		{
			name: "jq_named_arguments",
			in:   map[string]any{"command": []string{"/bin/jq", "-n", "--arg", "client_secret"}, "args": []string{opaque, "--arg", "request_id", opaque, "--arg", "bearer", opaque, "$bearer"}},
			want: map[string]any{"command": []string{"/bin/jq", "-n", "--arg", "client_secret"}, "args": []string{Marker, "--arg", "request_id", opaque, "--arg", "bearer", Marker, "$bearer"}},
		},
		{
			name: "httpie_password",
			in:   map[string]any{"command": []any{"http"}, "args": []any{"-a", "bob:mapleRiver99", "example.org"}},
			want: map[string]any{"command": []any{"http"}, "args": []any{"-a", "bob:" + Marker, "example.org"}},
		},
		{
			name: "httpie_bearer",
			in:   map[string]any{"command": []string{"https", "-A", "bearer"}, "args": []string{"-a", opaque, "example.org"}},
			want: map[string]any{"command": []string{"https", "-A", "bearer"}, "args": []string{"-a", Marker, "example.org"}},
		},
		{
			name: "scheme_is_not_a_command",
			in:   map[string]any{"args": []any{"--scheme", "http", "-a", "localhost:8080"}},
			want: map[string]any{"args": []any{"--scheme", "http", "-a", "localhost:8080"}},
		},
		{
			name: "auth_type_after_value",
			in:   map[string]any{"command": []string{"http", "-a", opaque}, "args": []any{"-A", "bearer", "example.org"}},
			want: map[string]any{"command": []string{"http", "-a", Marker}, "args": []any{"-A", "bearer", "example.org"}},
		},
		{
			name: "scheme_after_proxy",
			in:   map[string]any{"command": []string{"proxy"}, "args": []any{"http", "-a", "localhost:8080"}},
			want: map[string]any{"command": []string{"proxy"}, "args": []any{"http", "-a", "localhost:8080"}},
		},
		{
			name: "jq_plural",
			in:   map[string]any{"command": []string{"jq", "--arg", "tokens", "4096", "--arg", "client_secret", "$ENV"}},
			want: map[string]any{"command": []string{"jq", "--arg", "tokens", "4096", "--arg", "client_secret", "$ENV"}},
		},
		{
			name: "hex_bearer",
			in:   map[string]any{"args": []string{"--bearer", "0123456789abcdef0123456789abcdef01234567"}},
			want: map[string]any{"args": []string{"--bearer", Marker}},
		},
		{
			name: "image_entrypoint",
			in:   map[string]any{"image": "proxy", "args": []any{"http", "-a", "0.0.0.0:8080"}},
			want: map[string]any{"image": "proxy", "args": []any{"http", "-a", "0.0.0.0:8080"}},
		},
		{
			name: "attached_httpie_flags",
			in:   map[string]any{"command": []string{"https", "-Abearer"}, "args": []any{"-a" + opaque, "example.org"}},
			want: map[string]any{"command": []string{"https", "-Abearer"}, "args": []any{"-a" + Marker, "example.org"}},
		},
		{
			name: "string_command_proxy",
			in:   map[string]any{"command": "proxy", "args": []any{"http", "-a", "localhost:8080"}},
			want: map[string]any{"command": "proxy", "args": []any{"http", "-a", "localhost:8080"}},
		},
		{
			name: "string_command_httpie",
			in:   map[string]any{"command": "http", "args": []string{"-a", "bob:mapleRiver99"}},
			want: map[string]any{"command": "http", "args": []string{"-a", "bob:" + Marker}},
		},
		{
			name: "string_command_curl",
			in:   map[string]any{"command": "/usr/bin/curl", "args": []any{"-u", "bob:mapleRiver99"}},
			want: map[string]any{"command": "/usr/bin/curl", "args": []any{"-u", "bob:" + Marker}},
		},
		{
			name: "httpie_username",
			in:   map[string]any{"command": []string{"http", "--auth"}, "args": []string{opaque, "example.org"}},
			want: map[string]any{"command": []string{"http", "--auth"}, "args": []string{opaque, "example.org"}},
		},
		{
			name: "httpie_long_bearer",
			in:   map[string]any{"command": []string{"http", "--auth"}, "args": []string{opaque, "-A", "bearer"}},
			want: map[string]any{"command": []string{"http", "--auth"}, "args": []string{Marker, "-A", "bearer"}},
		},
		{
			name: "httpie_end_of_options",
			in:   map[string]any{"command": []any{"http"}, "args": []any{"--", "--auth", opaque, "--bearer", opaque}},
			want: map[string]any{"command": []any{"http"}, "args": []any{"--", "--auth", opaque, "--bearer", opaque}},
		},
		{
			name: "end_of_options_across_boundary",
			in:   map[string]any{"command": []string{"http", "--", "--auth"}, "args": []string{opaque}},
			want: map[string]any{"command": []string{"http", "--", "--auth"}, "args": []string{opaque}},
		},
		{
			name: "jq_end_of_options",
			in:   map[string]any{"command": "jq", "args": []string{"--", "--arg", "client_secret", opaque}},
			want: map[string]any{"command": "jq", "args": []string{"--", "--arg", "client_secret", opaque}},
		},
		{
			name: "jq_literal_separator",
			in:   map[string]any{"command": "jq", "args": []string{"--arg", "sep", "--", "--arg", "client_secret", opaque}},
			want: map[string]any{"command": "jq", "args": []string{"--arg", "sep", "--", "--arg", "client_secret", Marker}},
		},
		{
			name: "init_wrapper",
			in:   map[string]any{"command": []string{"/sbin/tini", "-g", "--"}, "args": []any{"server", "--bearer", opaque}},
			want: map[string]any{"command": []string{"/sbin/tini", "-g", "--"}, "args": []any{"server", "--bearer", Marker}},
		},
		{
			name: "end_of_child_options",
			in:   map[string]any{"command": "dumb-init", "args": []string{"--", "server", "--", "--auth", opaque}},
			want: map[string]any{"command": "dumb-init", "args": []string{"--", "server", "--", "--auth", opaque}},
		},
		{
			name: "split_oauth_flags",
			in:   map[string]any{"command": []string{"tool", "--code-verifier"}, "args": []string{opaque + "abc", "--client-sec", opaque, "--device-code", "MODEL-12", "--code-verifier", opaque}},
			want: map[string]any{"command": []string{"tool", "--code-verifier"}, "args": []string{Marker, "--client-sec", Marker, "--device-code", "MODEL-12", "--code-verifier", opaque}},
		},
		{
			name: "any_slices_flag_across_boundary",
			in: map[string]any{
				"command": []any{"docker", "login", "--password"},
				"args":    []any{"demoP4ss", "registry"},
			},
			want: map[string]any{
				"command": []any{"docker", "login", "--password"},
				"args":    []any{Marker, "registry"},
			},
		},
		{
			name: "string_slices_flag_across_boundary",
			in: map[string]any{
				"command": []string{"docker", "login", "--password"},
				"args":    []string{"demoP4ss", "registry"},
			},
			want: map[string]any{
				"command": []string{"docker", "login", "--password"},
				"args":    []string{Marker, "registry"},
			},
		},
		{
			name: "mixed_any_command_string_args",
			in: map[string]any{
				"command": []any{"my-cli", "--token"},
				"args":    []string{"demoTok99", "--verbose"},
			},
			want: map[string]any{
				"command": []any{"my-cli", "--token"},
				"args":    []string{Marker, "--verbose"},
			},
		},
		{
			name: "mixed_string_command_any_args",
			in: map[string]any{
				"command": []string{"my-cli", "--api-key"},
				"args":    []any{"demoKey99", "extra"},
			},
			want: map[string]any{
				"command": []string{"my-cli", "--api-key"},
				"args":    []any{Marker, "extra"},
			},
		},
		{
			name: "flag_in_command_already_consumed",
			in: map[string]any{
				"command": []string{"app", "--password", "demoP4ss"},
				"args":    []string{"registry"},
			},
			want: map[string]any{
				"command": []string{"app", "--password", Marker},
				"args":    []string{"registry"},
			},
		},
		{
			name: "flag_followed_by_non_string_in_command",
			in: map[string]any{
				"command": []any{"app", "--password", 42},
				"args":    []any{"registry"},
			},
			want: map[string]any{
				"command": []any{"app", "--password", Marker},
				"args":    []any{"registry"},
			},
		},
		{
			name: "flag_at_end_of_command_followed_by_flag_in_args",
			in: map[string]any{
				"command": []string{"docker", "login", "--password"},
				"args":    []string{"--verbose", "registry"},
			},
			want: map[string]any{
				"command": []string{"docker", "login", "--password"},
				"args":    []string{"--verbose", "registry"},
			},
		},
		{
			name: "flag_at_end_of_command_followed_by_secret_flag_in_args",
			in: map[string]any{
				"command": []string{"docker", "login", "--password"},
				"args":    []string{"--token", "demoTok99", "registry"},
			},
			want: map[string]any{
				"command": []string{"docker", "login", "--password"},
				"args":    []string{"--token", Marker, "registry"},
			},
		},
		{
			name: "non_string_in_args_preserves_positions",
			in: map[string]any{
				"command": []any{"docker", "login", "-p"},
				"args":    []any{123, "registry"},
			},
			want: map[string]any{
				"command": []any{"docker", "login", "-p"},
				"args":    []any{123, "registry"},
			},
		},
		{
			name: "command_flag_and_args_command_flag",
			in: map[string]any{
				"command": []string{"curl", "--password"},
				"args":    []string{"demoP4ss", "-u", "alice:demoP4ss2", "https://api.example"},
			},
			want: map[string]any{
				"command": []string{"curl", "--password"},
				"args":    []string{Marker, "-u", "alice:" + Marker, "https://api.example"},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Object(tc.in)
			if err != nil {
				t.Fatalf("Object error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("mismatch:\ngot:  %#v\nwant: %#v", got, tc.want)
			}
		})
	}

	t.Run("find_object_across_command_args", func(t *testing.T) {
		in := map[string]any{
			"command": []any{"docker", "login", "--password"},
			"args":    []any{"demoP4ss", "registry"},
		}
		got, err := FindObject(in)
		if err != nil {
			t.Fatalf("FindObject error: %v", err)
		}
		want := []ObjectFinding{{Path: "args[0]", Rule: "named-value"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("FindObject = %#v, want %#v", got, want)
		}
	})
}

func TestObjectCycleDetectionAndSharedContainers(t *testing.T) {
	t.Run("large_self_slice_fails_fast_without_huge_alloc", func(t *testing.T) {
		s := make([]any, 1000)
		s[0] = s
		got, err := Object(s)
		if err == nil {
			t.Fatalf("Object = %#v, want cycle error", got)
		}
		if got != nil {
			t.Errorf("Object returned non-nil value with error")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "cycl") {
			t.Errorf("error %q does not mention cycle", err.Error())
		}
		allocs := testing.AllocsPerRun(5, func() {
			_, _ = Object(s)
		})
		if allocs > 100 {
			t.Errorf("Object on cyclic 1000-elem slice did %v allocs/op, want <= 100", allocs)
		}
		if _, err := FindObject(s); err == nil || !strings.Contains(strings.ToLower(err.Error()), "cycl") {
			t.Errorf("FindObject error = %v, want cycle error", err)
		}
	})

	t.Run("cyclic_map_and_indirect_cycle", func(t *testing.T) {
		m := map[string]any{}
		m["self"] = m
		_, err := Object(m)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "cycl") {
			t.Fatalf("cyclic map error = %v, want cycle error", err)
		}

		a := map[string]any{}
		b := []map[string]any{a}
		a["back"] = b
		_, err = Object(b)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "cycl") {
			t.Fatalf("cyclic []map[string]any error = %v, want cycle error", err)
		}
	})

	t.Run("shared_containers_side_by_side_allowed", func(t *testing.T) {
		sharedMap := map[string]any{"password": "demoP4ss", "host": "db.local"}
		sharedSlice := []any{"--token", "demoTok99"}
		sharedMapSlice := []map[string]any{sharedMap, sharedMap}
		root := map[string]any{
			"m1": sharedMap,
			"m2": sharedMap,
			"s1": sharedSlice,
			"s2": sharedSlice,
			"ms": sharedMapSlice,
		}
		gotAny, err := Object(root)
		if err != nil {
			t.Fatalf("shared non-cyclic containers failed: %v", err)
		}
		got := gotAny.(map[string]any)
		m1 := got["m1"].(map[string]any)
		m2 := got["m2"].(map[string]any)
		if m1["password"] != Marker || m2["password"] != Marker {
			t.Fatalf("shared maps not redacted: m1=%#v m2=%#v", m1, m2)
		}
		m1["host"] = "mutated"
		if m2["host"] != "db.local" || sharedMap["host"] != "db.local" {
			t.Fatalf("output shared map storage across copies or with input")
		}
		s1 := got["s1"].([]any)
		s2 := got["s2"].([]any)
		if s1[1] != Marker || s2[1] != Marker {
			t.Fatalf("shared slices not redacted: s1=%#v s2=%#v", s1, s2)
		}
	})

	t.Run("shared_containers_below_cycle_depth_allowed", func(t *testing.T) {
		sharedMap := map[string]any{"password": "demoP4ss", "host": "db.local"}
		sharedSlice := []any{"--token", "demoTok99"}
		sharedMapSlice := []map[string]any{sharedMap, sharedMap}
		var v any = map[string]any{
			"m1": sharedMap,
			"m2": sharedMap,
			"s1": sharedSlice,
			"s2": sharedSlice,
			"ms": sharedMapSlice,
		}
		for range cycleDepth + 8 {
			v = []any{v}
		}
		if _, err := Object(v); err != nil {
			t.Fatalf("shared containers below cycleDepth failed: %v", err)
		}
		if _, err := FindObject(v); err != nil {
			t.Fatalf("FindObject on shared containers below cycleDepth failed: %v", err)
		}
	})

	t.Run("shrinking_subslice_not_a_cycle", func(t *testing.T) {
		buf := make([]any, 2)
		a := buf[:2]
		b := buf[:1]
		a[1] = b
		var v any = a
		for range cycleDepth + 4 {
			v = []any{v}
		}
		if _, err := Object(v); err != nil {
			t.Fatalf("non-cyclic subslice below cycleDepth failed: %v", err)
		}
		got, err := Object(a)
		if err != nil {
			t.Fatalf("non-cyclic subslice failed: %v", err)
		}
		want := []any{nil, []any{nil}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("growing_subslice_cycle_detected", func(t *testing.T) {
		buf := make([]any, 2)
		a := buf[:1]
		b := buf[:2]
		a[0] = b
		_, err := Object(a)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "cycl") {
			t.Fatalf("cyclic subslice error = %v, want cycle error", err)
		}
	})
}

func TestObjectNumbersInStrongSecretLists(t *testing.T) {
	in := map[string]any{
		"passwords":      []any{123456, 789012},
		"apiKeys":        []any{123456},
		"passwordsCount": 2,
		"tokens":         []any{12, 34},
		"keys":           []any{1, 2},
		"secrets":        []any{1, 2},
	}
	want := map[string]any{
		"passwords":      []any{Marker, Marker},
		"apiKeys":        []any{Marker},
		"passwordsCount": 2,
		"tokens":         []any{12, 34},
		"keys":           []any{1, 2},
		"secrets":        []any{1, 2},
	}
	got, err := Object(in)
	if err != nil {
		t.Fatalf("Object error: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mismatch:\ngot:  %#v\nwant: %#v", got, want)
	}

	// Single number under plural strong name stays as a count.
	countObj := map[string]any{"passwords": 3, "apiKeys": 5}
	gotCount, err := Object(countObj)
	if err != nil {
		t.Fatalf("Object error: %v", err)
	}
	if !reflect.DeepEqual(gotCount, countObj) {
		t.Fatalf("counts changed:\ngot:  %#v\nwant: %#v", gotCount, countObj)
	}

	// FindObject reports only the hidden list elements.
	findings, err := FindObject(in)
	if err != nil {
		t.Fatalf("FindObject error: %v", err)
	}
	wantFindings := []ObjectFinding{
		{Path: "apiKeys[0]", Rule: "named-value"},
		{Path: "passwords[0]", Rule: "named-value"},
		{Path: "passwords[1]", Rule: "named-value"},
	}
	if !reflect.DeepEqual(findings, wantFindings) {
		t.Fatalf("FindObject = %#v, want %#v", findings, wantFindings)
	}
}

func BenchmarkObject(b *testing.B) {
	rng := rand.New(rand.NewPCG(1, 2))
	podListRaw := []byte(genJSON1M(rng))
	podList, err := Decode(podListRaw)
	if err != nil {
		b.Fatal(err)
	}
	// Smaller 32-pod slice from PodList for a medium object benchmark.
	medPods := map[string]any{
		"kind":       "PodList",
		"apiVersion": "v1",
		"items":      podList.(map[string]any)["items"].([]any)[:32],
	}
	k8sCases, err := cases.LoadObjects(os.DirFS(filepath.Join("..", "..")), "testdata/objects")
	if err != nil {
		b.Fatal(err)
	}
	i := slices.IndexFunc(k8sCases, func(c cases.Object) bool { return c.Name == "deployment_env_args_probes_volumes" })
	deployment, err := Decode(k8sCases[i].Input)
	if err != nil {
		b.Fatal(err)
	}
	goTypes := map[string]any{
		"metadata": map[string]string{"name": "api", "namespace": "prod", "app": "checkout"},
		"args":     []string{"--host", "db.internal", "--port", "5432", "--workers", "8"},
		"env": []map[string]any{
			{"name": "LOG_LEVEL", "value": "info"},
			{"name": "DB_HOST", "value": "db.internal"},
			{"name": "MAX_TOKENS", "value": "4096"},
			{"name": "CACHE_KEY", "value": "v2:checkout"},
		},
	}
	var deep any = map[string]any{"host": "db.internal", "port": 5432}
	for i := range 10 {
		deep = map[string]any{fmt.Sprintf("level_%d", i): []any{deep}}
	}

	for _, bm := range []struct {
		name string
		obj  any
	}{
		{"fixture", deployment},
		{"podlist-32", medPods},
		{"go-types", goTypes},
		{"deep-20", deep},
	} {
		b.Run(bm.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Object(bm.obj); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// TestObjectTime checks that a long string in a list does not take longer for
// each secret in it.
func TestObjectTime(t *testing.T) {
	if testing.Short() {
		t.Skip("measures time")
	}
	measure := func(n int) time.Duration {
		in := []string{"--" + strings.Repeat("x", n) + strings.Repeat(" password=Amber44", n/16)}
		best := time.Hour
		for range 5 {
			start := time.Now()
			if _, err := Object(in); err != nil {
				t.Fatal(err)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	if short, long := measure(8<<10), measure(128<<10); long > 64*short {
		t.Errorf("16 times as much takes %d times as long", long/short)
	}
}

// hidesMore reports whether b is a with nothing changed but more of it hidden.
func hidesMore(a, b any) bool {
	if b == any(Marker) {
		return true
	}
	switch a := a.(type) {
	case map[string]any:
		b, ok := b.(map[string]any)
		if !ok || len(a) != len(b) {
			return false
		}
		for k, v := range a {
			if w, ok := b[k]; !ok || !hidesMore(v, w) {
				return false
			}
		}
		return true
	case []any:
		b, ok := b.([]any)
		return ok && slices.EqualFunc(a, b, hidesMore)
	case string:
		b, ok := b.(string)
		if !ok {
			return false
		}
		parts := strings.Split(b, Marker)
		if len(parts) == 1 {
			return a == b
		}
		first, last := parts[0], parts[len(parts)-1]
		if !strings.HasPrefix(a, first) || !strings.HasSuffix(a[len(first):], last) {
			return false
		}
		a = a[len(first) : len(a)-len(last)]
		for _, part := range parts[1 : len(parts)-1] {
			at := strings.Index(a, part)
			if at < 0 {
				return false
			}
			a = a[at+len(part):]
		}
		return true
	}
	return reflect.DeepEqual(a, b)
}
