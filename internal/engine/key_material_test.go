package engine

import (
	"strconv"
	"strings"
	"testing"
)

func TestCredentialLiteral(t *testing.T) {
	value := strings.Repeat("aZ12cD34", 4)
	label := "session secret is set to "
	r := Rules{IDs: NewIDKey()}
	id := strings.TrimPrefix(r.Text("password="+value), "password=")
	if got := r.Text(label + value + " password=" + value); got != label+id+" password="+id {
		t.Errorf("different IDs: %q", got)
	}
	obj, err := Object(map[string]any{
		"message": label + value, "request_id": value,
		"fernet_key": value, "aes_key": value,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := obj.(map[string]any)
	if m["message"] != label+Marker || m["request_id"] != value || m["fernet_key"] != Marker || m["aes_key"] != Marker {
		t.Errorf("object: %v", obj)
	}
	if got := Text(label + value + "\xff"); got != label+value+"\xff" {
		t.Errorf("partial value: %q", got)
	}
}

func BenchmarkCredentialProse(b *testing.B) {
	for _, n := range []int{128, 2048} {
		text := strings.Repeat("session secret is set to "+strings.Repeat("x", 65)+" Fernet(b'bad') ", n)
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			b.ReportAllocs()
			for b.Loop() {
				Text(text)
			}
		})
	}
}
