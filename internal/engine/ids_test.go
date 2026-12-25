package engine

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestIDCorpus(t *testing.T) {
	r := Rules{IDs: NewIDKey()}
	id := regexp.MustCompile(`\[REDACTED-[0-9a-f]{16}\]`)
	for _, c := range loadCases(t) {
		got := r.Text(c.Input)
		if plain := id.ReplaceAllString(got, Marker); plain != c.Want {
			t.Errorf("%s: masking changed: %q, want %q", c.ID, plain, c.Want)
		}
		if again := r.Text(got); got != again {
			t.Errorf("%s: second pass changed %q to %q", c.ID, got, again)
		}
		if clean := Text(got); clean != got {
			t.Errorf("%s: plain pass changed %q to %q", c.ID, got, clean)
		}
	}
}

func TestIDObjects(t *testing.T) {
	r := Rules{IDs: NewIDKey()}
	id := regexp.MustCompile(`\[REDACTED-[0-9a-f]{16}\]`)
	for _, tc := range loadObjectCases(t) {
		in, err := Decode(tc.Input)
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.Object(in)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Encode(got, "")
		if err != nil {
			t.Fatal(err)
		}
		plain, err := Decode(id.ReplaceAll(raw, []byte(Marker)))
		want, wantErr := Decode(tc.Want)
		if err != nil || wantErr != nil || !reflect.DeepEqual(plain, want) {
			t.Errorf("%s: changed masking: %s", tc.Name, raw)
		}
		if again, err := r.Object(got); err != nil || !reflect.DeepEqual(got, again) {
			t.Errorf("%s: second pass changed %s to %v (%v)", tc.Name, raw, again, err)
		}
	}
}

func TestIDMarker(t *testing.T) {
	// RFC 4231 test case 1. HMAC pads the 20-byte key with zeros.
	var key IDKey
	for i := range 20 {
		key[i] = 0x0b
	}
	const want = "[REDACTED-b0344c61d8db3853]"
	if got := key.marker("Hi There"); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if !IsMarker(want) || markerLen(want+"tail") != len(want) {
		t.Fatal("ID marker not recognized")
	}
	for _, s := range []string{"", want[:len(want)-1], want + "extra", "[REDACTED-abc]", "[REDACTED-0123456789abcdeg]", "[REDACTED-0123456789abcdef0]"} {
		if IsMarker(s) {
			t.Fatalf("unexpected marker: %s", s)
		}
	}
	r := Rules{IDs: &key}
	if got := r.render("Hi There", []Finding{{Start: 0, End: 5}, {Start: 4, End: 8}}); got != want {
		t.Errorf("overlapping findings: %s", got)
	}
	if got := r.Text("password=" + want + " next=1 password=hunter2"); strings.Contains(got, "hunter2") || !strings.Contains(got, want) {
		t.Errorf("existing marker and new value: %s", got)
	}
	const pem = "-----BEGIN PRIVATE KEY-----\nYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=\n-----END PRIVATE KEY-----\n"
	if got := r.Text(pem); got != Marker+"\n" {
		t.Errorf("PEM: %q", got)
	}
}

func TestIDBoundaries(t *testing.T) {
	r := Rules{IDs: NewIDKey()}
	long := "password=$" + "{" + strings.Repeat("A", maxHarmlessLen-3) + "}"
	for _, s := range []string{long + `"hunter2"`, "password: |\n  hunter2 \n"} {
		got := r.Text(s)
		if strings.Contains(got, "hunter2") || !strings.Contains(got, idPrefix) || r.Text(got) != got || Text(got) != got {
			t.Errorf("repeat pass: %q -> %q -> %q", s, got, r.Text(got))
		}
	}
	for _, m := range []string{Marker, r.IDs.marker("old")} {
		input := "password=[" + m + ",hunter2]"
		if got := r.Text(input); got != "password=["+m+","+r.IDs.marker("hunter2")+"]" || r.Text(got) != got {
			t.Errorf("list boundaries: %s", got)
		}
		for _, s := range []string{
			`"password": ` + m + "suffix",
			"password=" + m + "suffix",
			"password=[" + m + "suffix]",
			"postgres%3A%2F%2Fapp%3A" + m + "suffix%40db",
		} {
			if got := r.Text(s); strings.Contains(got, "suffix") || !strings.Contains(got, idPrefix) {
				t.Errorf("value adjacent to marker: %q -> %q", s, got)
			}
		}
	}
}

func TestIDRepeatPass(t *testing.T) {
	const id = "[REDACTED-0123456789abcdef]"
	r := customRules(t, Config{Patterns: map[string]string{
		"tag":  "TED-[0-9a-f]{8,}",
		"tail": "ef]suffix",
	}})
	for _, key := range []*IDKey{nil, &IDKey{1}} {
		r.IDs = key
		for _, s := range []string{id, "Bearer abc" + id, "prefix " + id + " " + id} {
			if got := r.Text(s); got != s {
				t.Errorf("repeat pass: %q -> %q", s, got)
			}
		}
		for _, s := range []string{"Bearer abcdef1234567890" + id, id + "suffix", id + " TED-12345678", "[REDACTED-12345678]"} {
			if got := r.Text(s); strings.Contains(got, "abcdef1234567890") || strings.Contains(got, "suffix") || strings.Contains(got, "TED-12345678") {
				t.Errorf("outside marker: %q -> %q", s, got)
			}
		}
	}
}

func TestIDMarkerSequences(t *testing.T) {
	r := customRules(t, Config{Fields: []string{"internal_ref"}})
	const id = "[REDACTED-0123456789abcdef]"
	for _, key := range []*IDKey{nil, &IDKey{1}} {
		r.IDs = key
		for _, m := range []string{Marker, id} {
			for _, s := range []string{
				"Bearer " + m + id,
				"internal_ref: [" + m + " " + m + "]",
				"internal_ref: [" + m + ", " + id + "]",
				"password=[" + m + " " + id + "]",
			} {
				if got := r.Text(s); got != s {
					t.Errorf("%q -> %q", s, got)
				}
			}
			for field, value := range map[string]string{"password=": "foo" + m, "internal_ref: ": "foo " + m + " suffix"} {
				s := field + "[" + value + "]"
				if got := r.Text(s); got != field+"["+key.marker(value)+"]" {
					t.Errorf("%q -> %q", s, got)
				}
			}
		}
	}
}

func BenchmarkIDs(b *testing.B) {
	r := Rules{IDs: NewIDKey()}
	for _, tc := range []struct{ name, input string }{
		{"clean", "level=info request=ok took=300ms"},
		{"password", `level=warn component=db msg="connect failed" host=pg-primary.internal password=correct-horse-92 retry=3`},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				r.Text(tc.input)
			}
		})
	}
}
