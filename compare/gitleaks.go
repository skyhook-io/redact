package compare

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/skyhook-io/redact/internal/cases"
	"github.com/zricethezav/gitleaks/v8/detect"
	"github.com/zricethezav/gitleaks/v8/report"
)

func setupGitleaks() (Tool, error) {
	d, err := detect.NewDetectorDefaultConfig()
	if err != nil {
		return Tool{}, err
	}
	return Tool{
		Name:     "gitleaks",
		Module:   "github.com/zricethezav/gitleaks/v8",
		Settings: "DetectString with default rules, no path. Harness masks reported secrets with [REDACTED].",
		Docs:     "https://github.com/gitleaks/gitleaks",
		Text: func(s string) (string, error) {
			return maskGitleaks(s, d.DetectString(s))
		},
	}, nil
}

// Gitleaks reports locations for the entire match, which may include the
// variable name. Only give it credit for the secret inside that match.
func maskGitleaks(s string, findings []report.Finding) (string, error) {
	if len(findings) == 0 {
		return s, nil
	}
	// DetectString uses zero-based lines. After the first line, column
	// one is the preceding newline byte, which Match itself trims.
	bases := []int{0}
	for i, c := range s {
		if c == '\n' {
			bases = append(bases, i)
		}
	}
	spans := make([]cases.Span, 0, len(findings))
	for _, f := range findings {
		if f.StartLine < 0 || f.StartLine >= len(bases) || f.StartColumn < 1 || f.StartColumn-1 > len(s)-bases[f.StartLine] {
			return "", errors.New("invalid Gitleaks match position")
		}
		tail := strings.TrimLeft(s[bases[f.StartLine]+f.StartColumn-1:], "\n")
		if f.Secret == "" || !strings.Contains(f.Match, f.Secret) || !strings.HasPrefix(tail, f.Match) {
			return "", errors.New("cannot locate Gitleaks secret in reported match")
		}
		// Like report.Finding.Redact, replace every occurrence within
		// Match, leaving identical values elsewhere alone.
		start := len(s) - len(tail)
		for rest := f.Match; ; {
			before, after, ok := strings.Cut(rest, f.Secret)
			if !ok {
				break
			}
			start += len(before)
			spans = append(spans, cases.Span{Start: start, End: start + len(f.Secret)})
			start += len(f.Secret)
			rest = after
		}
	}
	slices.SortFunc(spans, func(a, b cases.Span) int { return cmp.Compare(a.Start, b.Start) })
	merged := spans[:0]
	for _, span := range spans {
		if n := len(merged); n > 0 && span.Start < merged[n-1].End {
			merged[n-1].End = max(merged[n-1].End, span.End)
		} else {
			merged = append(merged, span)
		}
	}
	return cases.Replace(s, merged), nil
}
