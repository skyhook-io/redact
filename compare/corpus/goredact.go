package corpus

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/baum-ai/goredact"
)

// goredactExcludedRules lists non-credential rule IDs in goredact.
// All 67 rules in goredact v0.5.0 target credentials/secrets; this map
// documents the explicit filter for personal-data categories.
var goredactExcludedRules = map[string]bool{
	"email":       true,
	"phone":       true,
	"credit-card": true,
	"iban":        true,
	"us-ssn":      true,
}

type goredactSpecFile struct {
	Rules []goredactSpecRule `json:"rules"`
}

type goredactSpecRule struct {
	ID         string `json:"id"`
	MinProfile string `json:"minProfile"`
	Fixtures   struct {
		Match   []string `json:"match"`
		NoMatch []string `json:"nomatch"`
	} `json:"fixtures"`
}

func loadGoredact(opts Options) (Set, error) {
	const mod = "github.com/baum-ai/goredact"
	s := Set{
		Name:             "goredact",
		Source:           "goredact",
		Module:           mod,
		Version:          modVersion(mod),
		Selection:        "internal/rules/specs/*.json fixtures.match (spans via goredact ProfileDeep OnFinding) and fixtures.nomatch (excluding cross-rule negatives)",
		ExcludedByReason: map[string]int{},
	}

	dir, err := ResolveModuleDir(opts, "goredact", mod)
	if err != nil {
		s.Skipped = true
		s.SkipReason = err.Error()
		return s, nil
	}
	s.SourceDir = dir

	files, err := filepath.Glob(filepath.Join(dir, "internal", "rules", "specs", "*.json"))
	if err != nil {
		return s, err
	}
	if len(files) == 0 {
		s.Skipped = true
		s.SkipReason = "no spec JSON files found under " + filepath.Join(dir, "internal", "rules", "specs")
		return s, nil
	}
	slices.Sort(files)

	// It locates the secrets in positive fixtures and finds the negative ones of
	// a rule in which another rule does find something.
	var deepFindings []goredact.Finding
	deepEng, err := goredact.New(goredact.Config{
		Profile: goredact.ProfileDeep,
		OnFinding: func(f goredact.Finding) {
			deepFindings = append(deepFindings, f)
		},
	})
	if err != nil {
		return s, err
	}
	ctx := context.Background()
	var buf bytes.Buffer

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return s, err
		}
		var spec goredactSpecFile
		if err := json.Unmarshal(raw, &spec); err != nil {
			return s, fmt.Errorf("parse %s: %w", f, err)
		}
		relPath, _ := filepath.Rel(dir, f)

		for _, rule := range spec.Rules {
			if goredactExcludedRules[rule.ID] {
				for range len(rule.Fixtures.Match) + len(rule.Fixtures.NoMatch) {
					s.exclude("non-credential rule id")
				}
				continue
			}

			seq := 0
			for _, text := range rule.Fixtures.Match {
				deepFindings = deepFindings[:0]
				buf.Reset()
				if _, err := deepEng.Redact(ctx, &buf, strings.NewReader(text)); err != nil {
					s.exclude("goredact span lookup error")
					continue
				}
				var spans []Span
				for _, fd := range deepFindings {
					if fd.RuleID == rule.ID && fd.Start >= 0 && fd.End > fd.Start && int(fd.End) <= len(text) {
						spans = append(spans, Span{Start: int(fd.Start), End: int(fd.End)})
					}
				}
				// If a more specific rule subsumed the span, accept all findings.
				if len(spans) == 0 {
					for _, fd := range deepFindings {
						if fd.Start >= 0 && fd.End > fd.Start && int(fd.End) <= len(text) {
							spans = append(spans, Span{Start: int(fd.Start), End: int(fd.End)})
						}
					}
				}
				spans = mergeSpans(len(text), spans)
				if len(spans) == 0 {
					s.exclude("no secret span confirmed by goredact")
					continue
				}
				seq++
				s.Text = append(s.Text, Case{
					ID:       fmt.Sprintf("%s/%d", rule.ID, seq),
					Source:   "goredact",
					RuleID:   rule.ID,
					Location: fmt.Sprintf("%s#%s", relPath, rule.ID),
					Text:     text,
					Secrets:  spans,
				})
				s.Imported++
			}

			for _, text := range rule.Fixtures.NoMatch {
				deepFindings = deepFindings[:0]
				buf.Reset()
				if _, err := deepEng.Redact(ctx, &buf, strings.NewReader(text)); err != nil {
					s.exclude("goredact nomatch check error")
					continue
				}
				if len(deepFindings) > 0 {
					s.exclude("cross-rule negative (flagged by another goredact rule)")
					continue
				}
				seq++
				s.Text = append(s.Text, Case{
					ID:       fmt.Sprintf("%s/%d", rule.ID, seq),
					Source:   "goredact",
					RuleID:   rule.ID,
					Location: fmt.Sprintf("%s#%s", relPath, rule.ID),
					Text:     text,
					Keep:     true,
				})
				s.Imported++
			}
		}
	}

	return s, nil
}
