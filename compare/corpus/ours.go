package corpus

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/skyhook-io/redact/internal/cases"
)

func loadOurs(opts Options) (Set, error) {
	const mod = "github.com/skyhook-io/redact"
	s := Set{
		Name:             "ours",
		Source:           "ours",
		Module:           mod,
		Version:          modVersion(mod),
		SourceDir:        opts.RepoRoot,
		Selection:        "testdata/cases/*.txt and testdata/objects/*.json via internal/cases",
		ExcludedByReason: map[string]int{},
	}

	root := opts.RepoRoot
	if root == "" {
		s.Skipped = true
		s.SkipReason = "repository root not configured"
		return s, nil
	}

	fsys := os.DirFS(root)
	casesDir := filepath.Join(root, "testdata", "cases")
	objectsDir := filepath.Join(root, "testdata", "objects")

	_, errCases := os.Stat(casesDir)
	_, errObjects := os.Stat(objectsDir)
	if os.IsNotExist(errCases) && os.IsNotExist(errObjects) {
		s.Skipped = true
		s.SkipReason = "testdata/cases and testdata/objects do not exist yet in " + root
		return s, nil
	}

	if errCases == nil {
		textCases, err := cases.LoadText(fsys, "testdata/cases")
		if err != nil {
			return s, err
		}
		for _, tc := range textCases {
			c := Case{
				ID:       tc.ID,
				Source:   "ours",
				RuleID:   tc.Detector,
				Location: "testdata/cases/" + tc.Detector,
				Text:     tc.Input,
				Keep:     tc.Keep(),
			}
			if !c.Keep {
				if len(tc.Secrets) > 0 {
					c.Secrets = make([]Span, len(tc.Secrets))
					for i, sp := range tc.Secrets {
						c.Secrets[i] = Span{Start: sp.Start, End: sp.End}
					}
				} else if spans := deriveMarkerSpans(tc.Input, tc.Want, cases.Marker); len(spans) > 0 {
					c.Secrets = spans
				} else {
					s.exclude("unmarked want diff without plain marker spans")
					continue
				}
			}
			s.Text = append(s.Text, c)
			s.Imported++
		}
	}

	if errObjects == nil {
		objCases, err := cases.LoadObjects(fsys, "testdata/objects")
		if err != nil {
			return s, err
		}
		for i, oc := range objCases {
			id := oc.Name
			if id == "" {
				id = fmt.Sprintf("object/%d", i+1)
			}
			s.Objects = append(s.Objects, ObjectCase{
				ID:       id,
				Source:   "ours",
				RuleID:   "objects",
				Location: "testdata/objects",
				Input:    oc.Input,
				Want:     oc.Want,
			})
			s.Imported++
		}
	}

	return s, nil
}

// deriveMarkerSpans recovers spans for block cases that provide --- want with
// [REDACTED] markers rather than «...» marks.
func deriveMarkerSpans(input, want, marker string) []Span {
	if !strings.Contains(want, marker) {
		return nil
	}
	parts := strings.Split(want, marker)
	if len(parts) < 2 || !strings.HasPrefix(input, parts[0]) || !strings.HasSuffix(input, parts[len(parts)-1]) {
		return nil
	}
	pos := len(parts[0])
	endLimit := len(input) - len(parts[len(parts)-1])
	if endLimit <= pos {
		return nil
	}
	var spans []Span
	for i := 1; i < len(parts)-1; i++ {
		if parts[i] == "" {
			return nil
		}
		idx := strings.Index(input[pos:endLimit], parts[i])
		if idx <= 0 {
			return nil
		}
		spans = append(spans, Span{Start: pos, End: pos + idx})
		pos = pos + idx + len(parts[i])
	}
	if endLimit <= pos {
		return nil
	}
	spans = append(spans, Span{Start: pos, End: endLimit})
	return spans
}
