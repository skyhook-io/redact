package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestManifestValidJSON(t *testing.T) {
	for _, c := range loadCases(t) {
		if c.Detector != "kubernetes-secret" {
			continue
		}
		trimmed := strings.TrimSpace(c.Input)
		if !json.Valid([]byte(trimmed)) {
			continue
		}
		got := Text(c.Input)
		if !json.Valid([]byte(strings.TrimSpace(got))) {
			t.Errorf("%s: output is not valid JSON\n  in  %s\n  got %s", c.ID, c.Input, got)
		}
	}
}

func TestManifestNoAllocs(t *testing.T) {
	inputs := []string{
		`{"kind":"Secret","name":"db","namespace":"prod"}`,
		`{"kind":"Secret","data":{"a":null,"b":"","c":"[REDACTED]"}}`,
		`{"items":[{"data":{"mode":"fast"},"kind":"ConfigMap"}],"kind":"List"}`,
		`{"items":[{"data":{"a":null,"b":"","c":"[REDACTED]"}}],"kind":"SecretList"}`,
		"apiVersion: v1\nkind: ConfigMap\ndata:\n  mode: fast\n",
		"apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: ConfigMap\n  data:\n    mode: fast\n",
	}
	for _, s := range inputs {
		if n := testing.AllocsPerRun(50, func() {
			if got := Text(s); got != s {
				t.Errorf("%q changed to %q", s, got)
			}
		}); n != 0 {
			t.Errorf("%q: %v allocations", s, n)
		}
	}
}

func TestManifestEdgeCases(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "json secret with ownerReferences kind Secret",
			in: `{
  "apiVersion": "v1",
  "kind": "Secret",
  "metadata": {
    "name": "child",
    "ownerReferences": [
      {
        "apiVersion": "v1",
        "kind": "Secret",
        "name": "parent"
      }
    ]
  },
  "data": {
    "login": "ZGVtbw=="
  }
}`,
			want: `{
  "apiVersion": "v1",
  "kind": "Secret",
  "metadata": {
    "name": "child",
    "ownerReferences": [
      {
        "apiVersion": "v1",
        "kind": "Secret",
        "name": "parent"
      }
    ]
  },
  "data": {
    "login": "[REDACTED]"
  }
}`,
		},
		{
			name: "yaml SecretList item with ownerReferences kind Secret",
			in: `apiVersion: v1
kind: SecretList
items:
- metadata:
    name: child
    ownerReferences:
    - apiVersion: v1
      kind: Secret
      name: parent
  data:
    login: ZGVtbw==
- stringData:
    note: secretvalue
`,
			want: `apiVersion: v1
kind: SecretList
items:
- metadata:
    name: child
    ownerReferences:
    - apiVersion: v1
      kind: Secret
      name: parent
  data:
    login: [REDACTED]
- stringData:
    note: [REDACTED]
`,
		},
		{
			name: "json SecretList with inline item objects",
			in: `{
  "apiVersion": "v1",
  "kind": "SecretList",
  "items": [
    {"metadata": {"data": {"keep": "harmless"}}, "data": {"a": "ZGVtbw==", "b": "aGVsbG8="}},
    {"stringData": {"c": "myvalue", "d": null}}
  ]
}`,
			want: `{
  "apiVersion": "v1",
  "kind": "SecretList",
  "items": [
    {"metadata": {"data": {"keep": "harmless"}}, "data": {"a": "[REDACTED]", "b": "[REDACTED]"}},
    {"stringData": {"c": "[REDACTED]", "d": null}}
  ]
}`,
		},
		{
			name: "one-line JSON SecretList ignores nested arrays in items",
			in:   `{"items":[[{"data":{"keep":"harmless"}}],{"data":{"login":"ZGVtbw=="}}],"kind":"SecretList"}`,
			want: `{"items":[[{"data":{"keep":"harmless"}}],{"data":{"login":"[REDACTED]"}}],"kind":"SecretList"}`,
		},
		{
			name: "pretty JSON Secret with two members closing brace on same line",
			in: `{
  "apiVersion": "v1",
  "kind": "Secret",
  "data": { "one": "ZGVtbw==", "two": "aGVsbG8=",
    "three": "d29ybGQ=", "four": null }
}`,
			want: `{
  "apiVersion": "v1",
  "kind": "Secret",
  "data": { "one": "[REDACTED]", "two": "[REDACTED]",
    "three": "[REDACTED]", "four": null }
}`,
		},
		{
			name: "yaml Secret with quoted key and multiline flow map",
			in: `apiVersion: v1
kind: Secret
"data": {
  one: ZGVtbw==
  two: null
}
`,
			want: `apiVersion: v1
kind: Secret
"data": {
  one: [REDACTED]
  two: null
}
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Text(tc.in)
			if got != tc.want {
				t.Fatalf("Text mismatch\n  got:\n%s\n  want:\n%s", got, tc.want)
			}
			if again := Text(got); again != got {
				t.Errorf("second pass changed text:\n%s", again)
			}
			if s := stream(tc.in); s != got {
				t.Errorf("stream mismatch\n  stream:\n%s\n  text:\n%s", s, got)
			}
			if json.Valid([]byte(strings.TrimSpace(tc.in))) && !json.Valid([]byte(strings.TrimSpace(got))) {
				t.Errorf("output is not valid JSON:\n%s", got)
			}
		})
	}
}
