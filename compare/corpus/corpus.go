// Package corpus loads test cases from this repository and imports cases at
// run time from each compared tool's own rules, fixtures, and tests.
package corpus

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/skyhook-io/redact/compare"
	"github.com/skyhook-io/redact/compare/grade"
)

// Span is a half-open byte range [Start, End) in Case.Text.
type Span = grade.Span

// Case is one imported text or keep case.
type Case struct {
	ID       string // unique within its Set
	Source   string // source tool name (ours, betterleaks, goredact, ...)
	RuleID   string // rule or detector heading in the source
	Location string // relative file:line in the source
	Text     string
	Secrets  []Span // empty when Keep is true
	Keep     bool
	Label    Label // what a kept text of another project looks like
}

// ObjectCase is one JSON object input/want pair.
type ObjectCase struct {
	ID       string
	Source   string
	RuleID   string
	Location string
	Input    json.RawMessage
	Want     json.RawMessage
}

// Set holds every case loaded from one source together with import accounting.
type Set struct {
	Name             string
	Source           string
	Module           string
	Version          string
	SourceCommit     string
	SourceDir        string
	Selection        string
	Text             []Case
	Objects          []ObjectCase
	Imported         int
	Excluded         int
	ExcludedByReason map[string]int
	Skipped          bool
	SkipReason       string
}

func (s *Set) exclude(reason string) {
	if s.ExcludedByReason == nil {
		s.ExcludedByReason = map[string]int{}
	}
	s.Excluded++
	s.ExcludedByReason[reason]++
}

// Options configures corpus discovery and filtering.
type Options struct {
	RepoRoot   string            // repository root containing testdata/
	CompareDir string            // directory containing compare/go.mod for go list -m
	Sources    map[string]string // explicit source overrides from -src name=dir
	Sets       []string          // if non-empty, load only these set names
}

// AllSetNames lists every corpus set in report order.
var AllSetNames = []string{
	"ours",
	"betterleaks",
	"goredact",
	"mask-go",
	"portcullis",
	"flare-redact",
	"pii-shield",
}

// IsValidSetName reports whether name is a registered corpus set.
func IsValidSetName(name string) bool {
	return slices.Contains(AllSetNames, name)
}

// Load reads every selected corpus set. Missing optional clone sets are returned
// with Skipped=true rather than failing the whole run.
func Load(opts Options) ([]Set, error) {
	want := map[string]bool{}
	for _, name := range opts.Sets {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if !IsValidSetName(name) {
			return nil, fmt.Errorf("unknown set %q (valid: %s)", name, strings.Join(AllSetNames, ", "))
		}
		want[name] = true
	}
	include := func(name string) bool {
		return len(want) == 0 || want[name]
	}

	var sets []Set
	loaders := []struct {
		name string
		fn   func(Options) (Set, error)
	}{
		{"ours", loadOurs},
		{"betterleaks", loadBetterleaks},
		{"goredact", loadGoredact},
		{"mask-go", loadMaskGo},
		{"portcullis", loadPortcullis},
		{"flare-redact", loadFlareRedact},
		{"pii-shield", loadPIIShield},
	}
	for _, l := range loaders {
		if !include(l.name) {
			continue
		}
		s, err := l.fn(opts)
		if err != nil {
			return nil, fmt.Errorf("load corpus %s: %w", l.name, err)
		}
		for i := range s.Text {
			if c := &s.Text[i]; c.Keep && s.Name != "ours" {
				c.Label = labelOf(c.Text)
			}
		}
		sets = append(sets, s)
	}
	return sets, nil
}

// ResolveModuleDir finds the directory of modPath using opts.Sources[sourceName]
// first, then `go list -m -f '{{.Dir}}' <modPath>` in opts.CompareDir.
func ResolveModuleDir(opts Options, sourceName, modPath string) (string, error) {
	if dir, ok := opts.Sources[sourceName]; ok && dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return "", err
		}
		if info, err := os.Stat(abs); err != nil || !info.IsDir() {
			return "", fmt.Errorf("source override %s=%q is not an existing directory", sourceName, dir)
		}
		return abs, nil
	}
	cmd := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", modPath)
	if opts.CompareDir != "" {
		cmd.Dir = opts.CompareDir
	}
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go list -m %s: %w", modPath, err)
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" {
		return "", fmt.Errorf("module %s has empty directory", modPath)
	}
	return dir, nil
}

// locateUnique locates each secret substring in text, succeeding only when
// every secret is non-empty, occurs exactly once in text, and the resulting
// spans do not overlap.
func locateUnique(text string, secrets []string) ([]Span, bool) {
	if len(secrets) == 0 {
		return nil, false
	}
	spans := make([]Span, 0, len(secrets))
	for _, sec := range secrets {
		if sec == "" {
			return nil, false
		}
		first := strings.Index(text, sec)
		if first < 0 {
			return nil, false
		}
		if strings.Index(text[first+1:], sec) >= 0 {
			return nil, false
		}
		spans = append(spans, Span{Start: first, End: first + len(sec)})
	}
	slices.SortFunc(spans, func(a, b Span) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	for i := 1; i < len(spans); i++ {
		if spans[i].Start < spans[i-1].End {
			return nil, false
		}
	}
	return spans, true
}

// mergeSpans normalizes, sorts, and merges overlapping (but not merely touching)
// spans.
func mergeSpans(textLen int, spans []Span) []Span {
	out := make([]Span, 0, len(spans))
	for _, s := range spans {
		if s.Start < 0 || s.End > textLen || s.End <= s.Start {
			continue
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Span) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	merged := out[:0]
	for _, s := range out {
		if len(merged) > 0 && s.Start < merged[len(merged)-1].End {
			merged[len(merged)-1].End = max(merged[len(merged)-1].End, s.End)
		} else {
			merged = append(merged, s)
		}
	}
	return merged
}

func modVersion(modPath string) string {
	return compare.ModuleVersion(modPath)
}
