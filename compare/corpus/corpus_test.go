package corpus

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvalScope(t *testing.T) {
	src := `package p
import (
	"encoding/base64"
	"fmt"
	"strings"
)
const (
	prefix = "tok_"
	count  = 4
	joined = prefix + strings.Repeat("ab", count)
	b64    = base64.StdEncoding.EncodeToString([]byte("hello"))
	fmtVal = fmt.Sprintf("%s:%d", prefix, len(prefix))
)
`
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	sc := newScope(nil)
	sc.collectDecls(af.Decls)

	tests := map[string]string{
		"joined": "tok_abababab",
		"b64":    "aGVsbG8=",
		"fmtVal": "tok_:4",
	}
	for k, want := range tests {
		got, ok := sc.lookupStr(k)
		if !ok || got != want {
			t.Errorf("%s = (%q, %v), want (%q, true)", k, got, ok, want)
		}
	}
}

func TestLocateUnique(t *testing.T) {
	spans, ok := locateUnique("a=foo b=bar", []string{"bar", "foo"})
	if !ok || len(spans) != 2 || spans[0] != (Span{Start: 2, End: 5}) || spans[1] != (Span{Start: 8, End: 11}) {
		t.Fatalf("locateUnique valid = (%v, %v)", spans, ok)
	}
	if _, ok := locateUnique("foo and foo", []string{"foo"}); ok {
		t.Error("duplicate occurrence must be rejected")
	}
	if _, ok := locateUnique("foo", []string{"missing"}); ok {
		t.Error("missing secret must be rejected")
	}
}

func TestFlareSkipWhenMissing(t *testing.T) {
	tmp := t.TempDir()
	s, err := loadFlareRedact(Options{
		CompareDir: tmp,
		Sources:    map[string]string{"flare-redact": tmp},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !s.Skipped || s.SkipReason == "" {
		t.Errorf("expected skipped set when conformance dir is missing, got %+v", s)
	}
}

func TestLoadFromModuleCache(t *testing.T) {
	compareDir, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Dir(compareDir)

	sets, err := Load(Options{
		RepoRoot:   repoRoot,
		CompareDir: compareDir,
		Sets:       []string{"betterleaks", "goredact", "mask-go", "portcullis"},
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(sets) != 4 {
		t.Fatalf("got %d sets, want 4", len(sets))
	}
	for _, s := range sets {
		if s.Skipped {
			t.Errorf("set %s unexpectedly skipped: %s", s.Name, s.SkipReason)
			continue
		}
		if s.Imported == 0 {
			t.Errorf("set %s imported 0 cases", s.Name)
		}
		t.Logf("%-12s imported=%4d (text=%d keep=%d obj=%d) excluded=%4d reasons=%v",
			s.Name, s.Imported, countNonKeep(s.Text), countKeep(s.Text), len(s.Objects), s.Excluded, s.ExcludedByReason)
		for _, c := range s.Text {
			if c.Keep && len(c.Secrets) > 0 {
				t.Errorf("%s/%s: Keep case has spans", s.Name, c.ID)
			}
			if !c.Keep && len(c.Secrets) == 0 {
				t.Errorf("%s/%s: non-Keep case has no spans", s.Name, c.ID)
			}
			for _, sp := range c.Secrets {
				if sp.Start < 0 || sp.End <= sp.Start || sp.End > len(c.Text) {
					t.Errorf("%s/%s: invalid span %v for len %d", s.Name, c.ID, sp, len(c.Text))
				}
			}
		}
	}
}

func TestLoadFlareRedactFromEnv(t *testing.T) {
	flareClone := os.Getenv("FLARE_REDACT_DIR")
	if flareClone == "" {
		t.Skip("FLARE_REDACT_DIR is empty; set it to a local flare-redact checkout to run this test")
	}
	compareDir, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Dir(compareDir)

	fsets, err := Load(Options{
		RepoRoot:   repoRoot,
		CompareDir: compareDir,
		Sources:    map[string]string{"flare-redact": flareClone},
		Sets:       []string{"flare-redact"},
	})
	if err != nil {
		t.Fatalf("Load flare-redact: %v", err)
	}
	fs := fsets[0]
	if fs.Skipped || fs.Imported == 0 {
		t.Fatalf("flare-redact with clone: skipped=%v imported=%d reason=%s", fs.Skipped, fs.Imported, fs.SkipReason)
	}
	t.Logf("%-12s imported=%4d (text=%d keep=%d obj=%d) excluded=%4d reasons=%v",
		fs.Name, fs.Imported, countNonKeep(fs.Text), countKeep(fs.Text), len(fs.Objects), fs.Excluded, fs.ExcludedByReason)
}

func TestLoadFlareRedactFixture(t *testing.T) {
	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "spec", "conformance")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	casesJSON := `{"cases":[{"name":"generic/pw","input":"password=demoP4ssValue"}]}`
	expectedJSON := `{"generic/pw":{"findings":[{"detector":"generic_assignment","start":0,"end":22}],"redact":"password=***"}}`
	if err := os.WriteFile(filepath.Join(confDir, "cases.json"), []byte(casesJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "expected.json"), []byte(expectedJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FLARE_REDACT_DIR", tmp)
	TestLoadFlareRedactFromEnv(t)
}

func TestLoadUnknownSetFails(t *testing.T) {
	_, err := Load(Options{Sets: []string{"does-not-exist"}})
	if err == nil {
		t.Fatal("expected error for unknown set name")
	}
	if !strings.Contains(err.Error(), "does-not-exist") || !strings.Contains(err.Error(), "ours") {
		t.Errorf("error %q should mention unknown set and valid names", err.Error())
	}
}

func countKeep(cs []Case) int {
	n := 0
	for _, c := range cs {
		if c.Keep {
			n++
		}
	}
	return n
}

func countNonKeep(cs []Case) int {
	return len(cs) - countKeep(cs)
}
