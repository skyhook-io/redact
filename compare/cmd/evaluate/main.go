// Command evaluate scores the current Redact build on pinned development data.
// By default it emits one boolean per public observation, in fixture order.
// Private input only ever produces aggregate counts.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/skyhook-io/redact"
	"github.com/skyhook-io/redact/compare/corpus"
	"github.com/skyhook-io/redact/compare/grade"
	"github.com/skyhook-io/redact/internal/engine"
)

type scores map[string][]bool

func (s scores) add(row string, hit bool) { s[row] = append(s[row], hit) }

type span struct {
	Start, End int
	Core       []int
	Neutral    bool
}

type example struct {
	ID, Text         string
	Spans, Negatives []span
}

// CredDetX and MAISecrets count Unicode code points. Redact reports bytes.
func findings(text string) []span {
	var out []span
	for _, f := range engine.Find(text) {
		if f.Start == f.End {
			continue
		}
		out = append(out, span{Start: utf8.RuneCountInString(text[:f.Start]), End: utf8.RuneCountInString(text[:f.End])})
	}
	return out
}

// Merge touching findings so two adjacent masks can cover a single label.
func (s scores) score(name string, e example, predicted []span) error {
	n := utf8.RuneCountInString(e.Text)
	slices.SortFunc(predicted, func(a, b span) int { return a.Start - b.Start })
	var merged []span
	for _, p := range predicted {
		if p.Start < 0 || p.Start >= p.End || p.End > n {
			return fmt.Errorf("invalid prediction")
		}
		if i := len(merged) - 1; i >= 0 && merged[i].End >= p.Start {
			merged[i].End = max(merged[i].End, p.End)
		} else {
			merged = append(merged, p)
		}
	}
	for _, label := range e.Spans {
		if label.Neutral {
			continue
		}
		a, b := label.Start, label.End
		if a < 0 || a >= b || b > n {
			return fmt.Errorf("invalid positive span")
		}
		if label.Core != nil {
			if len(label.Core) != 2 || label.Core[0] < a || label.Core[1] > b || label.Core[0] >= label.Core[1] {
				return fmt.Errorf("invalid core")
			}
			a, b = label.Core[0], label.Core[1]
		}
		s.add(name+" · secrets fully covered", slices.ContainsFunc(merged, func(p span) bool {
			return p.Start <= a && b <= p.End
		}))
	}
	for _, label := range e.Negatives {
		if label.Start < 0 || label.Start >= label.End || label.End > n {
			return fmt.Errorf("invalid negative span")
		}
		s.add(name+" · lookalikes touched", slices.ContainsFunc(merged, func(p span) bool {
			return p.Start < label.End && label.Start < p.End
		}))
	}
	return nil
}

func examples(r io.Reader, visit func(example) error) error {
	dec := json.NewDecoder(r)
	for {
		var e example
		if err := dec.Decode(&e); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		if err := visit(e); err != nil {
			return err
		}
	}
}

func (s scores) cred(root string) error {
	preds := map[string][]span{}
	for _, split := range []string{"bag-of-words", "dev", "test"} {
		f, err := os.Open(filepath.Join(root, split+".jsonl"))
		if err != nil {
			return err
		}
		err = examples(f, func(e example) error {
			switch split {
			case "bag-of-words":
				if _, ok := preds[e.ID]; ok {
					return fmt.Errorf("duplicate prediction")
				}
				preds[e.ID] = e.Spans
				return nil
			case "test":
				p, ok := preds[e.ID]
				if !ok {
					return fmt.Errorf("missing reference prediction")
				}
				delete(preds, e.ID)
				if err := s.score("TF-IDF test", e, p); err != nil {
					return err
				}
			}
			return s.score("CredDetX "+split, e, findings(e.Text))
		})
		f.Close()
		if err != nil {
			return err
		}
	}
	if len(preds) != 0 {
		return fmt.Errorf("unused predictions")
	}
	return nil
}

func (s scores) suites(root string) error {
	sets, err := corpus.Load(corpus.Options{
		Sources:  map[string]string{"flare-redact": filepath.Join(root, "flare-redact")},
		RepoRoot: "..", CompareDir: ".", Sets: corpus.AllSetNames[1:],
	})
	if err != nil {
		return err
	}
	for _, set := range sets {
		if set.Skipped || len(set.Text) == 0 {
			return fmt.Errorf("missing %s cases", set.Name)
		}
		// Some loaders enumerate maps. Make observation order independent of the process.
		slices.SortFunc(set.Text, func(a, b corpus.Case) int { return strings.Compare(a.ID, b.ID) })
		for _, c := range set.Text {
			result := grade.GradeText(c.Text, c.Secrets, redact.Text(c.Text), nil)
			if c.Keep {
				s.add("Six tool suites · keep cases changed", result.Changed)
				if c.Label == corpus.LabelPlain {
					s.add("Six tool suites · plain cases changed", result.Changed)
				}
			}
			for _, sec := range result.Secrets {
				s.add("Six tool suites · secrets hidden", sec.Status == grade.StatusHidden)
			}
		}
	}
	return nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// Use the same escaping as the marshaled object. A fragment can occur in a
// key, a string value, or a numeric value, including inside nested objects.
func jsonFragment(fragment string) string {
	quoted, _ := json.Marshal(fragment)
	return string(quoted[1 : len(quoted)-1])
}

func (s scores) transcripts(root string) error {
	for _, group := range []string{"positive", "negative", "encoded", "split"} {
		var data struct {
			Vectors []struct {
				Input, Mode, Expect string
				Chunks, Absent      []string
			}
		}
		if err := readJSON(filepath.Join(root, "redact-transcripts/vectors", group+".json"), &data); err != nil {
			return err
		}
		for _, v := range data.Vectors {
			input := v.Input
			var output string
			var obj any
			switch {
			case v.Mode == "stream":
				input = strings.Join(v.Chunks, "")
				var b strings.Builder
				w := redact.NewWriter(&b)
				for _, part := range v.Chunks {
					if _, err := io.WriteString(w, part); err != nil {
						return err
					}
				}
				if err := w.Close(); err != nil {
					return err
				}
				output = b.String()
			case (v.Mode == "jsonl" || v.Mode == "claude-code") && json.Unmarshal([]byte(input), &obj) == nil:
				before, _ := json.Marshal(obj)
				for i, fragment := range v.Absent {
					v.Absent[i] = jsonFragment(fragment)
				}
				got, err := redact.Object(obj)
				if err != nil {
					return err
				}
				after, err := json.Marshal(got)
				if err != nil {
					return err
				}
				input, output = string(before), string(after)
			default:
				output = redact.Text(input)
			}
			if v.Expect == "unchanged" {
				s.add("CrossVault · controls changed", output != input)
			} else {
				ok := output != input && !slices.ContainsFunc(v.Absent, func(fragment string) bool { return strings.Contains(output, fragment) })
				s.add("CrossVault · "+group+" passed", ok)
			}
		}
	}
	return nil
}

// Only the static fixtures with an explicit must-redact or must-not-flag verdict.
// These offsets come from JavaScript and count UTF-16 code units.
func (s scores) shapes(root string) error {
	for _, group := range []string{"accuracy", "real-world-shapes", "token-contexts"} {
		var data struct {
			Fixtures []struct {
				Content    string
				Expected   []span
				Assessment struct{ Kind string }
			}
		}
		if err := readJSON(filepath.Join(root, "redact-secret-benchmarks/fixtures", group, "corpus.json"), &data); err != nil {
			return err
		}
		for _, c := range data.Fixtures {
			switch c.Assessment.Kind {
			case "must-not-flag":
				s.add("redact-secret · controls changed", redact.Text(c.Content) != c.Content)
			case "must-redact":
				units := utf16.Encode([]rune(c.Content))
				for i, p := range c.Expected {
					if p.Start < 0 || p.Start >= p.End || p.End > len(units) {
						return fmt.Errorf("invalid UTF-16 range")
					}
					c.Expected[i].Start = len(utf16.Decode(units[:p.Start]))
					c.Expected[i].End = len(utf16.Decode(units[:p.End]))
				}
				if err := s.score("redact-secret", example{Text: c.Content, Spans: c.Expected}, findings(c.Content)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (s scores) unlabelled(root string) error {
	for _, dir := range []string{"loghub", "fluent-bit/tests"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".log") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if dir == "loghub" {
				for line := range bytes.SplitSeq(bytes.TrimSuffix(b, []byte("\n")), []byte("\n")) {
					text := strings.TrimRight(string(line), "\r")
					s.add("Loghub · lines changed", redact.Text(text) != text)
				}
			} else {
				s.add("Fluent Bit · files changed", redact.Text(string(b)) != string(b))
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	dir := filepath.Join(root, "redact/crates/redact-core/tests/fixtures/oss-slice")
	var manifest struct {
		Projects []struct {
			Project string
			Files   []struct {
				Path  string
				Bytes int
			}
		}
	}
	if err := readJSON(filepath.Join(dir, "manifest.json"), &manifest); err != nil {
		return err
	}
	for _, p := range manifest.Projects {
		for _, file := range p.Files {
			b, err := os.ReadFile(filepath.Join(dir, p.Project, file.Path))
			if err != nil || len(b) != file.Bytes {
				return fmt.Errorf("incomplete Censgate fixture")
			}
			s.add("Censgate · files changed", redact.Text(string(b)) != string(b))
		}
	}
	return nil
}

// Export individual findings for CredDetX's one-to-one overlap scorer.
func exportCredDetX(r io.Reader, w io.Writer) error {
	enc := json.NewEncoder(w)
	row := 0
	return examples(r, func(e example) error {
		row++
		if e.ID == "" || e.Text == "" {
			return fmt.Errorf("row %d requires id and text", row)
		}
		spans := make([]map[string]int, 0)
		for _, f := range findings(e.Text) {
			spans = append(spans, map[string]int{"start": f.Start, "end": f.End})
		}
		return enc.Encode(map[string]any{"id": e.ID, "spans": spans})
	})
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: evaluate <fixture-directory> or -private or -creddetx")
		os.Exit(2)
	}
	if os.Args[1] == "-creddetx" {
		if err := exportCredDetX(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "CredDetX export failed:", err)
			os.Exit(1)
		}
		return
	}
	s := scores{}
	if os.Args[1] == "-private" {
		err := examples(os.Stdin, func(e example) error {
			if e.Text == "" || e.Spans == nil || e.Negatives == nil {
				return fmt.Errorf("missing fields")
			}
			return s.score("MAISecrets", e, findings(e.Text))
		})
		if err != nil || len(s) == 0 {
			fmt.Fprintln(os.Stderr, "invalid private input")
			os.Exit(1)
		}
		for _, name := range []string{"MAISecrets · secrets fully covered", "MAISecrets · lookalikes touched"} {
			hits := 0
			for _, hit := range s[name] {
				if hit {
					hits++
				}
			}
			fmt.Printf("%s %d/%d\n", name, hits, len(s[name]))
		}
		return
	}
	for _, run := range []func(string) error{s.suites, s.cred, s.transcripts, s.shapes, s.unlabelled} {
		if err := run(os.Args[1]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(s); err != nil {
		panic(err)
	}
}
