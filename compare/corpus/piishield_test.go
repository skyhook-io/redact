package corpus

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestPIIShieldFixture(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"sdks/parity/cases.json": `[
			{"name": "hidden", "config": {"salt": "x"}, "input": "password=Sommer4711 ok", "expected": "password=[HIDDEN:0f0f0f] ok"},
			{"name": "number", "config": {"entity_type_labels": true}, "input": "{\"otp\": 928283}", "expected": "{\"otp\": \"[HIDDEN:key:0f0f0f]\"}"},
			{"name": "other settings", "config": {"min_secret_length": 64}, "input": "a", "expected": "a"},
			{"name": "card", "config": {}, "input": "card 4539148803436467 end", "expected": "card [HIDDEN:0f0f0f] end"}
		]`,
		"pkg/scanner/testdata/f6-corpus.tsv": "# label\nsecret\trandom\tAbC9xY2k\nsafe\tword\thouse\n",
		"pkg/scanner/phone_test.go": `package scanner
func TestPhone(t *testing.T) {
	for _, in := range []string{"order 12", "order 13"} {
		if out := ScanAndRedact(in); out != in { t.Error(out) }
	}
}`,
		"pkg/scanner/lines_test.go": `package scanner
const pw = "Winter" + "7413"
var rows = []struct{ in, secret string }{
	{"password=" + pw, pw},
	{"token='" + pw + "'", "'" + pw},
	{"twice " + pw + " password=" + pw, pw},
	{in: "name=lena", secret: "lena"}, // PII-Shield shows it
}
func TestTable(t *testing.T) {
	for _, tc := range rows {
		out := ScanAndRedact(tc.in)
		if strings.Contains(out, tc.secret) || !strings.Contains(out, "[HIDDEN") { t.Error(out) }
	}
}
func TestUnchanged(t *testing.T) {
	for _, in := range []string{"status=ok", "status=ok", fromElsewhere()} {
		if out := ScanAndRedact(in); out != in { t.Error(out) }
	}
}
func TestMarked(t *testing.T) {
	for _, line := range []string{"Cookie: a=b; sid=[[abc123]]"} {
		in, want := markedShape(line)
		if out := ScanAndRedact(in); !want.MatchString(out) { t.Error(out) }
	}
}
func TestMap(t *testing.T) {
	for in, secret := range map[string]string{"api_key=" + pw: pw} {
		if out := ScanAndRedact(in); strings.Contains(out, secret) { t.Error(out) }
	}
}
func TestKeeps(t *testing.T) {
	for _, in := range []string{"user=bob"} {
		if out := ScanAndRedact(in); in != "x" && !strings.Contains(out, "bob") { t.Error(out) }
	}
}
func TestSingle(t *testing.T) { ScanAndRedact("a") }
func TestHelper(t *testing.T) { isUUID("a") }
`,
	}
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	s, err := loadPIIShield(Options{Sources: map[string]string{"pii-shield": dir}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range s.Text {
		line := c.Text
		for _, sp := range slices.Backward(c.Secrets) {
			line = line[:sp.Start] + "[[" + line[sp.Start:sp.End] + "]]" + line[sp.End:]
		}
		if c.Keep != (len(c.Secrets) == 0) {
			t.Errorf("%s: Keep = %v with %d secrets", c.ID, c.Keep, len(c.Secrets))
		}
		got = append(got, line)
	}
	want := []string{
		"password=[[Winter7413]]",
		"token='[[Winter7413]]'",
		"status=ok",
		"Cookie: a=b; sid=[[abc123]]",
		"api_key=[[Winter7413]]",
		"password=[[Sommer4711]] ok",
		`{"otp": [[928283]]}`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("cases:\n got %q\nwant %q", got, want)
	}
	reasons := map[string]int{
		"test of a detector for personal data":                   2,
		"secret occurs more than once, or overlaps with another": 1,
		piishieldOtherSettings:                                   1,
		"empty or duplicate input":                               1,
		"unevaluated AST expression":                             1,
		"check that names no value":                              1,
		"test without a table of lines":                          1,
		"needs other settings":                                   1,
		"personal data (card)":                                   1,
		"generated token of the entropy threshold list":          2,
	}
	for reason, n := range reasons {
		if s.ExcludedByReason[reason] != n {
			t.Errorf("excluded for %q: %d, want %d", reason, s.ExcludedByReason[reason], n)
		}
	}
	if s.Excluded != 12 || s.Imported != len(want) {
		t.Errorf("excluded %d, imported %d, want 12 and %d (%v)", s.Excluded, s.Imported, len(want), s.ExcludedByReason)
	}
}
