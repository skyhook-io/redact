package engine

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/skyhook-io/redact/internal/cases"
)

// service is a row of a table in SERVICES.md.
type service struct {
	name  string
	codes []string // what is in `code`: rules, or names of settings
}

// loadServices reads the two parts of SERVICES.md: services whose keys we know
// by their format, and those we know by the name of a setting.
func loadServices(t *testing.T) (byFormat, byName []service, text string) {
	t.Helper()
	b, err := os.ReadFile("../../SERVICES.md")
	if err != nil {
		t.Fatal(err)
	}
	text = string(b)
	code := regexp.MustCompile("`([^`]+)`")
	into := &byFormat
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, "## Known by name") {
			into = &byName
		}
		cells := strings.Split(line, "|")
		if len(cells) != 4 || strings.HasPrefix(cells[1], "---") || strings.TrimSpace(cells[1]) == "Service" {
			continue
		}
		s := service{name: strings.TrimSpace(cells[1])}
		for _, m := range code.FindAllStringSubmatch(cells[2], -1) {
			s.codes = append(s.codes, m[1])
		}
		if len(s.codes) == 0 {
			t.Errorf("%s: nothing in `code` beside it", s.name)
		}
		*into = append(*into, s)
	}
	return byFormat, byName, text
}

// TestServices keeps SERVICES.md true: every token format is in it, what it
// names exists, and the numbers in it and in the README are the real ones.
func TestServices(t *testing.T) {
	byFormat, byName, text := loadServices(t)
	listed, seen := map[string]bool{}, map[string]bool{}
	for _, s := range slices.Concat(byFormat, byName) {
		if seen[strings.ToLower(s.name)] {
			t.Errorf("%s is listed twice", s.name)
		}
		seen[strings.ToLower(s.name)] = true
	}
	detectors := map[string]bool{}
	for _, d := range std().detectors {
		detectors[d.id] = true
	}
	for _, s := range byFormat {
		for _, id := range s.codes {
			listed[id] = true
			if !detectors[id] {
				t.Errorf("%s: there is no rule %s", s.name, id)
			}
		}
	}
	for _, tok := range tokens {
		if !listed[tok.id] {
			t.Errorf("%s is not in SERVICES.md; add it to the row of its service", tok.id)
		}
	}

	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		fmt.Sprintf("**%d services**", len(byFormat)),
		fmt.Sprintf("**%d more**", len(byName)),
	} {
		if !strings.Contains(text, want) {
			t.Errorf("SERVICES.md should say %s", want)
		}
		if !strings.Contains(string(readme), want) {
			t.Errorf("README.md should say %s", want)
		}
	}
}

// TestServiceSettings checks each setting in SERVICES.md with the kinds of
// value that keys without a format have, as text, YAML and data.
func TestServiceSettings(t *testing.T) {
	_, byName, _ := loadServices(t)
	for _, s := range byName {
		for _, name := range s.codes {
			for _, shape := range []string{"{{hex 40}}", "{{alnum 32}}", "{{hex 8}}-{{hex 4}}-4{{hex 3}}-a{{hex 3}}-{{hex 12}}"} {
				value, err := cases.Expand(shape, name)
				if err != nil {
					t.Fatal(err)
				}
				for _, text := range []string{
					name + "=" + value,
					"export " + name + `="` + value + `"`,
					"env:\n- name: " + name + "\n  value: " + value + "\n",
				} {
					if got, want := Text(text), strings.Replace(text, value, Marker, 1); got != want {
						t.Errorf("%s: got %q, want %q", s.name, got, want)
					}
				}
				got, err := Object(map[string]any{name: value})
				if err != nil {
					t.Fatal(err)
				}
				if got := got.(map[string]any)[name]; got != Marker {
					t.Errorf("%s: %s in an object is %q", s.name, name, got)
				}
			}
		}
	}
}
