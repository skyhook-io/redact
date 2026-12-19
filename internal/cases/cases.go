// Package cases reads the test cases in testdata. The library's own tests and
// the comparison with other tools use the same cases.
//
// A text case is one line, with what must be hidden between « and »:
//
//	# aws-access-key-id
//	key «AKIA{{base32 16}}» used
//	see docs for the AKIA prefix
//
// The heading names the detector that has to find the marked parts. A line
// without marks must not change. Blank lines and lines starting with "//" are
// skipped. Text that does not fit on one line, or whose result is not a plain
// replacement, is written as a block:
//
//	--- input
//	...
//	--- want
//	...
//	--- end
//
// The want part is optional when the input has marks, and may then differ from
// them only in quotes. The last line break of
// each part is not in the text; end it with an empty line to have one.
//
// No token-shaped text is stored: {{...}} placeholders are replaced by values
// that look real and are the same on every run. See Expand.
package cases

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"strings"
)

// Marker is what a secret is replaced with.
const Marker = "[REDACTED]"

// Text is one text case.
type Text struct {
	ID       string // heading/number, such as aws-access-key-id/2
	Detector string // the heading
	Input    string // without the marks
	Secrets  []Span // the marked parts of Input, in order
	Want     string
}

// Span is the half-open byte range [Start, End).
type Span struct{ Start, End int }

// Keep reports whether the input must stay as it is.
func (t Text) Keep() bool { return t.Want == t.Input }

// Object is one object case. Input and Want are JSON.
type Object struct {
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
	Want  json.RawMessage `json:"want"`
}

// LoadText reads every *.txt file in dir.
func LoadText(fsys fs.FS, dir string) ([]Text, error) {
	files, err := fs.Glob(fsys, path.Join(dir, "*.txt"))
	if err != nil {
		return nil, err
	}
	var all []Text
	seen := map[string]bool{}
	for _, f := range files {
		b, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		cs, err := ParseText(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, c := range cs {
			if seen[c.ID] {
				return nil, fmt.Errorf("%s: heading %q is already used in another file", f, c.Detector)
			}
			seen[c.ID] = true
		}
		all = append(all, cs...)
	}
	return all, nil
}

// LoadObjects reads every *.json file in dir, each an array of Object.
func LoadObjects(fsys fs.FS, dir string) ([]Object, error) {
	files, err := fs.Glob(fsys, path.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	var all []Object
	for _, f := range files {
		b, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		s, err := Expand(string(b), f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		var os []Object
		if err := json.Unmarshal([]byte(s), &os); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		all = append(all, os...)
	}
	return all, nil
}

// ParseText reads the text cases in one file.
func ParseText(file string) ([]Text, error) {
	var out []Text
	heading := ""
	count := map[string]int{}
	lines := strings.Split(file, "\n")
	add := func(n int, raw string, want *string) error {
		if heading == "" {
			return fmt.Errorf("line %d: a case before the first heading", n)
		}
		count[heading]++
		c := Text{ID: fmt.Sprintf("%s/%d", heading, count[heading]), Detector: heading}
		expanded, err := Expand(raw, c.ID)
		if err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		if c.Input, c.Secrets, err = unmark(expanded); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		if want == nil {
			c.Want = Replace(c.Input, c.Secrets)
		} else if c.Want, err = Expand(*want, c.ID); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		} else if noQuotes := strings.NewReplacer(`"`, "", `\`, ""); len(c.Secrets) > 0 && noQuotes.Replace(c.Want) != noQuotes.Replace(Replace(c.Input, c.Secrets)) {
			return fmt.Errorf("line %d: the marks say something else than the want part: use one of them", n)
		}
		out = append(out, c)
		return nil
	}
	for i := 0; i < len(lines); i++ {
		l, n := lines[i], i+1
		switch {
		case strings.HasPrefix(l, "# "):
			heading = strings.TrimSpace(l[2:])
		case l == "--- input":
			var input, want []string
			part, hasWant, closed := &input, false, false
			for i++; i < len(lines); i++ {
				if lines[i] == "--- end" {
					closed = true
					break
				}
				if lines[i] == "--- want" {
					part, hasWant = &want, true
					continue
				}
				*part = append(*part, lines[i])
			}
			if !closed {
				return nil, fmt.Errorf("line %d: no --- end", n)
			}
			var w *string
			if hasWant {
				s := strings.Join(want, "\n")
				w = &s
			}
			if err := add(n, strings.Join(input, "\n"), w); err != nil {
				return nil, err
			}
		case strings.TrimSpace(l) == "", strings.HasPrefix(l, "//"):
		default:
			if err := add(n, l, nil); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// Replace returns text with each span replaced by Marker.
func Replace(text string, spans []Span) string {
	var b strings.Builder
	last := 0
	for _, s := range spans {
		b.WriteString(text[last:s.Start])
		b.WriteString(Marker)
		last = s.End
	}
	b.WriteString(text[last:])
	return b.String()
}

func unmark(s string) (string, []Span, error) {
	var b strings.Builder
	var spans []Span
	for {
		i := strings.Index(s, "«")
		if i < 0 {
			break
		}
		j := strings.Index(s, "»")
		if j < i {
			return "", nil, fmt.Errorf("« without »")
		}
		b.WriteString(s[:i])
		start := b.Len()
		b.WriteString(s[i+len("«") : j])
		spans = append(spans, Span{start, b.Len()})
		s = s[j+len("»"):]
	}
	if strings.Contains(s, "»") {
		return "", nil, fmt.Errorf("» without «")
	}
	b.WriteString(s)
	return b.String(), spans, nil
}
