package cases

import (
	"strings"
	"testing"
)

func TestParseText(t *testing.T) {
	got, err := ParseText("// about\n# one\n\na «{{alnum 8}}» b «x»\nplain {{ .Template }}\n# two\n--- input\nl1 «s»\nl2\n\n--- end\n--- input\nin{{cr}}\n--- want\nout\n--- end\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("%d cases", len(got))
	}
	c := got[0]
	if c.ID != "one/1" || c.Want != "a [REDACTED] b [REDACTED]" || len(c.Input) != len("a 12345678 b x") || c.Keep() {
		t.Errorf("%+v", c)
	}
	if c.Input[c.Secrets[1].Start:c.Secrets[1].End] != "x" {
		t.Errorf("%+v", c)
	}
	if c := got[1]; c.ID != "one/2" || c.Input != "plain {{ .Template }}" || !c.Keep() {
		t.Errorf("%+v", c)
	}
	if c := got[2]; c.ID != "two/1" || c.Input != "l1 s\nl2\n" || c.Want != "l1 [REDACTED]\nl2\n" {
		t.Errorf("%+v", c)
	}
	if c := got[3]; c.Input != "in\r" || c.Want != "out" {
		t.Errorf("%+v", c)
	}
	for _, bad := range []string{"no heading", "# h\na «b", "# h\na » b", "# h\n{{nope 3}}", "# h\n--- input\nx", "# h\n--- input\n«a» b\n--- want\n[REDACTED]\n--- end"} {
		if _, err := ParseText(bad); err == nil {
			t.Errorf("no error for %q", bad)
		}
	}
}

func TestExpand(t *testing.T) {
	in := "{{alnum 20}} {{alnum 20}} {{github 36}} {{jwt}}"
	a, err := Expand(in, "seed")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := Expand(in, "seed"); a != b {
		t.Error("not repeatable")
	}
	if b, _ := Expand(in, "other"); a == b {
		t.Error("the seed has no effect")
	}
	f := strings.Fields(a)
	if f[0] == f[1] || len(f[0]) != 20 {
		t.Errorf("%q", f[:2])
	}
	if g := f[2]; len(g) != 36 || g[30:] != checksum(g[:30]) {
		t.Errorf("%q", g)
	}
	if strings.Count(f[3], ".") != 2 || !strings.HasPrefix(f[3], "eyJ") {
		t.Errorf("%q", f[3])
	}
}
