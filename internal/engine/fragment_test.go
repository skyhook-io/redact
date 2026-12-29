package engine

import (
	"strings"
	"testing"
)

func TestTokenFragment(t *testing.T) {
	const prefix = "ghp_" + "abc12345"
	const preview = prefix + "•••WXYZ"
	for _, in := range []string{preview, prefix + strings.Repeat("*", 65536) + "tail", prefix + "\x1b[31m***\x1b[0mWXYZ"} {
		if got := Text(in + " id=789"); got != Marker+" id=789" {
			t.Errorf("unexpected result for %d bytes: %.64q", len(in), got)
		}
	}
	withID := Rules{IDs: NewIDKey()}
	full := prefix + strings.Repeat("a8Z", 9)
	if got := withID.Text("***" + full + "***and"); got != "***"+withID.Text(full)+"***and" {
		t.Errorf("emphasis changed ID: %s", got)
	}
	id := withID.Text(preview)
	if !strings.HasPrefix(id, "[REDACTED-") || withID.Text(preview+" "+preview) != id+" "+id || id == withID.Text(full) {
		t.Errorf("unexpected preview ID %q", id)
	}
	obj, err := Object(map[string]any{"message": preview, "request_id": "r-24"})
	if err != nil || obj.(map[string]any)["message"] != Marker || obj.(map[string]any)["request_id"] != "r-24" {
		t.Errorf("object: %v, %v", obj, err)
	}
	known, err := Rules{}.WithSecrets(preview + "-more")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []Rules{known, customRules(t, Config{Fields: []string{"extra"}})} {
		if got := r.Text("extra=" + preview + "-more"); got != "extra="+Marker {
			t.Errorf("overlapping rule: %q", got)
		}
	}
}

func BenchmarkTokenFragment(b *testing.B) {
	const prefixForBench = "ghp_" + "abc12345"
	text := strings.Repeat(prefixForBench+"** ", 4096)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for b.Loop() {
		Text(text)
	}
}
