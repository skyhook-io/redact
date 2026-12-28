package engine

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestManifestValidJSON(t *testing.T) {
	for _, c := range loadCases(t) {
		if c.Detector != "kubernetes-secret" && c.Detector != "docker-config" {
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

// A list can be longer than what Stream holds back. Wherever that runs out, the
// Secret in it stays whole.
func TestStreamLongList(t *testing.T) {
	for _, secret := range []string{
		"- apiVersion: v1\n  data:\n    foo: c2VjcmV0LXZhbHVl\n  kind: Secret\n  metadata:\n    name: s\n",
		"- data:\n    foo: c2VjcmV0LXZhbHVl\n  kind: Secret\n  metadata:\n    name: s\n",
	} {
		testLongList(t, secret)
	}
}

func testLongList(t *testing.T, secret string) {
	t.Helper()
	head := "apiVersion: v1\nitems:\n- apiVersion: v1\n  data:\n    log: |\n"
	for before := 0; before <= len(secret)+20; before += 5 {
		rest := maxManifest - len(head) - before
		text := head + strings.Repeat("      "+strings.Repeat("x", 1000)+"\n", rest/1007) + "      " + strings.Repeat("x", rest%1007) + "\n  kind: ConfigMap\n" + secret + "kind: List\n"
		var s Stream
		var b strings.Builder
		for line := range strings.Lines(text) {
			b.WriteString(s.Text(s.Next(line)))
		}
		b.WriteString(s.Text(s.Rest()))
		if got := b.String(); strings.Contains(got, "c2Vj") || got != Text(text) {
			t.Errorf("%d bytes before the limit: the Secret is shown, or the result is not that of Text", before)
		}
	}
}

// The command must not show a Secret of a list that is longer than what Stream
// holds back, as kubectl get secrets -o json prints it.
func TestStreamLongJSONList(t *testing.T) {
	for _, size := range []int{maxManifest / 5, maxManifest / 3, maxManifest/2 + 1} {
		item := "        {\n            \"apiVersion\": \"v1\",\n            \"data\": {\n                \"a\": \"" + strings.Repeat("QUJD", size/4) +
			"\",\n                \"b\": \"QUJE\"\n            },\n            \"kind\": \"Secret\",\n            \"metadata\": {\n                \"ownerReferences\": [\n" +
			"                    {\n                        \"apiVersion\": \"v1\"\n                    }\n                ]\n            }\n        }"
		text := "{\n    \"apiVersion\": \"v1\",\n    \"items\": [\n" + strings.Repeat(item+",\n", 6) + item + "\n    ],\n    \"kind\": \"List\"\n}\n"
		var s Stream
		var b strings.Builder
		for line := range strings.Lines(text) {
			b.WriteString(s.Text(s.Next(line)))
		}
		b.WriteString(s.Text(s.Rest()))
		if got := b.String(); strings.Contains(got, "QUJ") || got != Text(text) {
			t.Errorf("items of %d bytes: a Secret is shown, or the result is not that of Text", size)
		}
	}
}

// What a name holds must not get in the way of the value.
func TestObjectSecretInName(t *testing.T) {
	name := "BUNDLE_AKIA" + strings.Repeat("Q7", 8) + "__COM"
	for value, want := range map[string]string{"": "", "user:hunter2": Marker} {
		got, err := Object(map[string]any{name: value})
		if err != nil || len(got.(map[string]any)) != 1 {
			t.Fatal(got, err)
		}
		for _, v := range got.(map[string]any) {
			if v != want {
				t.Errorf("%q: got %q, want %q", value, v, want)
			}
		}
	}
}

// Objects around objects must not each read all lines again.
func TestManifestTime(t *testing.T) {
	if testing.Short() {
		t.Skip("measures time")
	}
	text := func(n int) string {
		var b strings.Builder
		b.WriteString(strings.Repeat(" \n", n*n/4))
		for i := n; i > 0; i-- {
			b.WriteString(strings.Repeat(" ", i) + "kind: Secret\n")
		}
		return b.String()
	}
	measure := func(s string) time.Duration {
		best := time.Hour
		for range 5 {
			start := time.Now()
			Text(s)
			best = min(best, time.Since(start))
		}
		return best
	}
	small, large := text(100), text(400)
	if s, l := measure(small), measure(large); l > 32*s { // 8 times as long
		t.Errorf("%d bytes take %v, %d take %v", len(small), s, len(large), l)
	}
}
