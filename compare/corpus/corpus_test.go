package corpus

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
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
		Sets:       []string{"betterleaks", "goredact", "mask-go", "portcullis", "pii-shield"},
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(sets) != 5 {
		t.Fatalf("got %d sets, want 5", len(sets))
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
	if fs.SourceCommit == "" {
		t.Errorf("flare-redact with -src clone has empty SourceCommit")
	}
	t.Logf("%-12s version=%s srcCommit=%s imported=%4d (text=%d keep=%d obj=%d) excluded=%4d reasons=%v",
		fs.Name, fs.Version, fs.SourceCommit, fs.Imported, countNonKeep(fs.Text), countKeep(fs.Text), len(fs.Objects), fs.Excluded, fs.ExcludedByReason)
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
	sets, err := Load(Options{
		Sources: map[string]string{"flare-redact": tmp},
		Sets:    []string{"flare-redact"},
	})
	if err != nil {
		t.Fatalf("Load flare-redact fixture: %v", err)
	}
	if len(sets) != 1 || sets[0].Skipped || sets[0].Imported != 1 {
		t.Fatalf("unexpected fixture set: %+v", sets)
	}
	if sets[0].SourceCommit != "unknown" {
		t.Errorf("non-git -src fixture SourceCommit = %q, want %q", sets[0].SourceCommit, "unknown")
	}
}

func TestFlareFindingSpansEdgeCases(t *testing.T) {
	t.Run("unsorted findings", func(t *testing.T) {
		in := "password=alphaVal1 token=betaVal2"
		want := "password=*** token=***"
		findings := []flareExpectedFinding{
			{Detector: "generic_assignment", Start: 19, End: len(in)},
			{Detector: "generic_assignment", Start: 0, End: 18},
		}
		got, ok := flareFindingSpans(in, want, findings)
		wantSpans := []Span{{Start: 9, End: 18}, {Start: 25, End: len(in)}}
		if !ok || !slices.Equal(got, wantSpans) {
			t.Fatalf("unsorted = (%v, %v), want (%v, true)", got, ok, wantSpans)
		}
	})

	t.Run("overlapping findings do not panic", func(t *testing.T) {
		in := "password=alphaVal1 done"
		want := "password=*** done"
		findings := []flareExpectedFinding{
			{Detector: "generic_assignment", Start: 0, End: 18},
			{Detector: "custom_token", Start: 9, End: 18},
		}
		got, ok := flareFindingSpans(in, want, findings)
		wantSpans := []Span{{Start: 9, End: 18}}
		if !ok || !slices.Equal(got, wantSpans) {
			t.Fatalf("overlapping = (%v, %v), want (%v, true)", got, ok, wantSpans)
		}
	})

	t.Run("skipped marker with internal space before structural finding", func(t *testing.T) {
		in := "hdr demoTokenPayload password=alphaVal1"
		want := "hdr [REDACTED JWT] password=***"
		findings := []flareExpectedFinding{
			{Detector: "jwt", Start: 4, End: 20},
			{Detector: "generic_assignment", Start: 21, End: len(in)},
		}
		got, ok := flareFindingSpans(in, want, findings)
		wantSpans := []Span{{Start: 4, End: 20}, {Start: 30, End: len(in)}}
		if !ok || !slices.Equal(got, wantSpans) {
			t.Fatalf("jwt before structural = (%v, %v), want (%v, true)", got, ok, wantSpans)
		}
	})

	t.Run("skipped partial mask before structural finding", func(t *testing.T) {
		in := "hdr pre-abc-payload-password=alphaVal1"
		want := "hdr pre-abc-***-password=***"
		findings := []flareExpectedFinding{
			{Detector: "custom_token", Start: 4, End: 19},
			{Detector: "generic_assignment", Start: 20, End: len(in)},
		}
		got, ok := flareFindingSpans(in, want, findings)
		wantSpans := []Span{{Start: 4, End: 19}, {Start: 29, End: len(in)}}
		if !ok || !slices.Equal(got, wantSpans) {
			t.Fatalf("partial mask before structural = (%v, %v), want (%v, true)", got, ok, wantSpans)
		}
	})

	t.Run("touching skipped marker before structural finding", func(t *testing.T) {
		in := "demoJwtPayloadpassword=alphaVal1"
		want := "[REDACTED JWT]password=***"
		findings := []flareExpectedFinding{
			{Detector: "jwt", Start: 0, End: 14},
			{Detector: "generic_assignment", Start: 14, End: len(in)},
		}
		got, ok := flareFindingSpans(in, want, findings)
		wantSpans := []Span{{Start: 0, End: 14}, {Start: 23, End: len(in)}}
		if !ok || !slices.Equal(got, wantSpans) {
			t.Fatalf("touching before structural = (%v, %v), want (%v, true)", got, ok, wantSpans)
		}
	})
}

func TestBetterleaksWalkAndHelpers(t *testing.T) {
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, "rules", "generic"), 0o755); err != nil {
		t.Fatal(err)
	}

	helpersSrc := `package rules

var _ = rulebuilder.Add(paramHelper("helper-param",
	rulebuilder.Match("tp", "k=demoAlphaVal99", "demoAlphaVal99"),
	rulebuilder.NoMatch("fp", "harmless plain line"),
))

var _ = rulebuilder.Add(localRuleHelper())
var _ = rulebuilder.Add(branchingHelper(true))
var _ = rulebuilder.Add(otherPkg.ExternalHelper())
var _ = rulebuilder.Add(existingRuleVar)
var _ = rulebuilder.Add(config.Rule{ID: "no-tests"})

func paramHelper(ruleID string, tests ...config.RuleTest) config.Rule {
	return config.Rule{
		ID:    ruleID,
		Tests: tests,
	}
}

func localRuleHelper() config.Rule {
	r := config.Rule{ID: "helper-local"}
	r.Tests = []config.RuleTest{
		rulebuilder.Match("tp", "v=demoBetaVal88", "demoBetaVal88"),
	}
	return r
}

func branchingHelper(flag bool) config.Rule {
	if flag {
		return config.Rule{ID: "branch-a"}
	}
	return config.Rule{ID: "branch-b"}
}
`
	genericSrc := `package generic

var _ = rulebuilder.Add(subRule())

func subRule() config.Rule {
	r := config.Rule{ID: "generic-sub"}
	r.Tests = []config.RuleTest{
		rulebuilder.Match("tp", "p=demoGammaVal77", "demoGammaVal77"),
	}
	return r
}
`
	if err := os.WriteFile(filepath.Join(tmp, "rules", "helpers.go"), []byte(helpersSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "rules", "generic", "sub.go"), []byte(genericSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	s, err := loadBetterleaks(Options{Sources: map[string]string{"betterleaks": tmp}})
	if err != nil {
		t.Fatalf("loadBetterleaks: %v", err)
	}
	if s.Imported != 4 {
		t.Fatalf("Imported = %d, want 4 (cases: %+v, excluded: %v)", s.Imported, s.Text, s.ExcludedByReason)
	}
	wantReasons := map[string]int{
		"helper did not return a single rule literal": 1,
		"unresolved rule helper call":                 1,
		"non-literal rulebuilder.Add argument":        1,
		"rule has no Tests field":                     1,
	}
	if s.Excluded != 4 {
		t.Fatalf("Excluded = %d, want 4 (reasons: %v)", s.Excluded, s.ExcludedByReason)
	}
	for reason, wantN := range wantReasons {
		if got := s.ExcludedByReason[reason]; got != wantN {
			t.Errorf("ExcludedByReason[%q] = %d, want %d (all: %v)", reason, got, wantN, s.ExcludedByReason)
		}
	}
	var seenSub bool
	for _, c := range s.Text {
		if c.RuleID == "generic-sub" && strings.HasPrefix(c.Location, "rules/generic/sub.go:") {
			seenSub = true
		}
	}
	if !seenSub {
		t.Errorf("missing case from rules/generic/sub.go: %+v", s.Text)
	}
}

func TestPortcullisTemplatePlaceholderCombinations(t *testing.T) {
	compareDir, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Dir(compareDir)

	sets, err := Load(Options{
		RepoRoot:   repoRoot,
		CompareDir: compareDir,
		Sets:       []string{"portcullis"},
	})
	if err != nil {
		t.Fatalf("Load portcullis: %v", err)
	}
	if len(sets) != 1 || sets[0].Skipped {
		t.Fatalf("unexpected portcullis set: %+v", sets)
	}
	texts := map[string]bool{}
	var placeholders int
	for _, c := range sets[0].Text {
		if !c.Keep {
			continue
		}
		texts[c.Text] = true
		if strings.HasPrefix(c.ID, "keep/TestConnectionStringRulesIgnoreTemplatePlaceholders/") {
			placeholders++
		}
	}
	for _, bare := range []string{"postgres://user:", "${PASSWORD}", "<password>"} {
		if texts[bare] {
			t.Errorf("bare list entry %q must not be imported as its own case", bare)
		}
	}
	for _, want := range []string{
		"postgres://user:${PASSWORD}@host.example.com/db",
		"mongodb+srv://user:{{ .Values.password }}@host.example.com/db",
		"amqps://user:$PASSWORD@host.example.com/db",
	} {
		if !texts[want] {
			t.Errorf("missing combined placeholder case %q", want)
		}
	}
	if placeholders != 54 {
		t.Errorf("got %d placeholder combination cases, want 54", placeholders)
	}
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

func TestDeriveMarkerSpans(t *testing.T) {
	if got := deriveMarkerSpans("ab", "ab[REDACTED]x[REDACTED]ab", "[REDACTED]"); got != nil {
		t.Errorf("overlapping ends = %v, want nil", got)
	}
	if got := deriveMarkerSpans("axby", "a[REDACTED]x[REDACTED]y", "[REDACTED]"); got != nil {
		t.Errorf("empty intermediate secret = %v, want nil", got)
	}
	got := deriveMarkerSpans("password=secret1\ntoken=secret2", "password=[REDACTED]\ntoken=[REDACTED]", "[REDACTED]")
	want := []Span{{Start: 9, End: 16}, {Start: 23, End: 30}}
	if !slices.Equal(got, want) {
		t.Errorf("valid block = %v, want %v", got, want)
	}
}

func TestLoadOurs(t *testing.T) {
	compareDir, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Dir(compareDir)

	sets, err := Load(Options{
		RepoRoot:   repoRoot,
		CompareDir: compareDir,
		Sets:       []string{"ours"},
	})
	if err != nil {
		t.Fatalf("Load ours: %v", err)
	}
	if len(sets) != 1 {
		t.Fatalf("got %d sets, want 1", len(sets))
	}
	s := sets[0]
	if s.Skipped {
		t.Fatalf("ours unexpectedly skipped: %s", s.SkipReason)
	}
	if countNonKeep(s.Text) == 0 || countKeep(s.Text) == 0 {
		t.Errorf("ours text cases: nonKeep=%d keep=%d, want both > 0", countNonKeep(s.Text), countKeep(s.Text))
	}
	if len(s.Objects) == 0 {
		t.Errorf("ours has 0 object cases, want > 0")
	}
	for _, c := range s.Text {
		if c.Keep && len(c.Secrets) > 0 {
			t.Errorf("ours/%s: Keep case has spans", c.ID)
		}
		if !c.Keep && len(c.Secrets) == 0 {
			t.Errorf("ours/%s: non-Keep case has no spans", c.ID)
		}
		for _, sp := range c.Secrets {
			if sp.Start < 0 || sp.End <= sp.Start || sp.End > len(c.Text) {
				t.Errorf("ours/%s: empty or invalid span %v for len %d", c.ID, sp, len(c.Text))
			}
		}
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

// When a module is updated, its new cases need labels: see labels.txt.
func TestLabels(t *testing.T) {
	sets, err := Load(Options{Sets: []string{"betterleaks", "goredact", "mask-go", "portcullis", "pii-shield"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sets {
		for _, c := range s.Text {
			if c.Keep && c.Label == LabelNone {
				t.Errorf("%s: %s has no label", s.Name, c.ID)
			}
		}
	}
}
