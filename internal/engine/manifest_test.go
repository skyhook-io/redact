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

// Logs must come out as they come in, also after a line that could be the first
// one of a Kubernetes object.
func TestStreamGoesOn(t *testing.T) {
	var s Stream
	if got := s.Next("apiVersion: v1\n"); got != "" {
		t.Fatalf("got %q at once", got)
	}
	for _, line := range []string{"2026-04-12T14:23:01Z INFO server started\n", "INFO: ready\n", "error: timeout\n"} {
		s = Stream{}
		s.Next("apiVersion: v1\n")
		if got := s.Next(line); got != "apiVersion: v1\n"+line {
			t.Errorf("after %q: got %q", line, got)
		}
	}
}
