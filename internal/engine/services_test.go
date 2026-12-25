package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/skyhook-io/redact/internal/cases"
)

// service is a row of a table in SERVICES.md.
type service struct {
	name      string
	codes     []string // what is in `code`: rules, or names of settings
	connector bool
}

// loadServices reads the format and setting tables, including the evidence
// for connector fields. The tests never fetch external sources.
func loadServices(t *testing.T) (byFormat, byName []service, text string) {
	t.Helper()
	b, err := os.ReadFile("../../SERVICES.md")
	if err != nil {
		t.Fatal(err)
	}
	text = string(b)
	code := regexp.MustCompile("`([^`]+)`")
	source := regexp.MustCompile(`^\[[^]]+\]\(https://github\.com/[^/]+/[^/]+/blob/[0-9a-f]{40}/[^ )]+#L[0-9]+(-L[0-9]+)?\)$`)
	provider := regexp.MustCompile(`^\[(Same name|Credential)\]\((https://[^ )]+)\)$`)
	revision := regexp.MustCompile(`^https://github\.com/[^/]+/[^/]+/(blob|tree)/[0-9a-f]{40}[/#]`)
	into := &byFormat
	connector := false
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, "## Known by name") {
			into = &byName
		}
		if strings.TrimSpace(line) == "### Connector fields" {
			connector = true
		}
		if !strings.HasPrefix(line, "|") || strings.HasPrefix(line, "|---") || strings.HasPrefix(line, "| Service |") {
			continue
		}
		cells := strings.Split(line, "|")
		if connector {
			if len(cells) != 6 || !source.MatchString(strings.TrimSpace(cells[4])) {
				t.Errorf("expected four columns and a pinned connector link: %s", line)
				continue
			}
			match := provider.FindStringSubmatch(strings.TrimSpace(cells[3]))
			if match == nil || strings.Contains(cells[4], "("+match[2]+")") {
				t.Errorf("expected a separate provider link labeled Same name or Credential: %s", line)
				continue
			}
			if strings.HasPrefix(match[2], "https://github.com/") && !revision.MatchString(match[2]) {
				t.Errorf("pin the provider link to a commit: %s", line)
			}
		} else if len(cells) != 4 {
			t.Errorf("invalid service row: %s", line)
			continue
		}
		s := service{name: strings.TrimSpace(cells[1]), connector: connector}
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
	fields := map[string]bool{}
	connectors := 0
	for _, s := range slices.Concat(byFormat, byName) {
		if seen[strings.ToLower(s.name)] {
			t.Errorf("%s is listed twice", s.name)
		}
		seen[strings.ToLower(s.name)] = true
		if s.connector {
			connectors++
			for _, field := range s.codes {
				fields[field] = true
			}
		}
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
	for _, tok := range serviceTokens() {
		if !listed[tok.id] {
			t.Errorf("%s is not in SERVICES.md; add it to the row of its service", tok.id)
		}
	}

	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	total := fmt.Sprint(len(byFormat) + len(byName))
	if i := len(total) - 3; i > 0 {
		total = total[:i] + "," + total[i:]
	}
	comparison, err := os.ReadFile("../../docs/comparison.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		fmt.Sprintf("%d services by token format", len(byFormat)),
		fmt.Sprintf("named settings for %d more", len(byName)-connectors),
	} {
		if !strings.Contains(string(comparison), want) {
			t.Errorf("docs/comparison.md should say %s", want)
		}
	}
	for _, want := range []string{
		total + " services",
		fmt.Sprintf("**%d services**", len(byFormat)),
		fmt.Sprintf("**%d more**", len(byName)-connectors),
		fmt.Sprintf("%d integrations", connectors),
		fmt.Sprintf("%d distinct field paths", len(fields)),
	} {
		if !strings.Contains(text, want) {
			t.Errorf("SERVICES.md should say %s", want)
		}
		if !strings.Contains(string(readme), want) {
			t.Errorf("README.md should say %s", want)
		}
	}
}

// TestServiceSettings exercises connector fields in JSON and environment
// variables in assignments, exports and Kubernetes manifests.
func TestServiceSettings(t *testing.T) {
	_, byName, _ := loadServices(t)
	// Keep exercising paths from retired or unverified integrations without
	// counting them as evidence of coverage for a named service.
	byName = append(byName, service{name: "example", connector: true, codes: []string{
		"credentials.user_secret", "$auth.web_scraping_api_password", "$auth.org_api_key",
		"$auth.logs_token", "HUSQVARNA_CLIENT_SECRET", "PICA_SECRET", "POMODASH_API_KEY", "privateApiKey",
	}})
	for _, s := range byName {
		for _, name := range s.codes {
			seed := name
			if s.connector {
				seed = s.name + "." + name
			}
			for _, shape := range []string{"{{hex 40}}", "{{alnum 32}}", "{{hex 8}}-{{hex 4}}-4{{hex 3}}-a{{hex 3}}-{{hex 12}}"} {
				value, err := cases.Expand(shape, seed)
				if err != nil {
					t.Fatal(err)
				}
				if s.connector {
					checkConnectorField(t, s.name, name, value)
					if name != strings.ToUpper(name) {
						continue // Only the uppercase fields are also environment variables.
					}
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

// Exercise the field in its original nesting, with non-secret neighbors.
func checkConnectorField(t *testing.T, name, path, value string) {
	t.Helper()
	configuration := func(v string) map[string]any {
		fields := strings.Split(path, ".")
		var nested any = v
		for _, key := range slices.Backward(fields[1:]) {
			nested = map[string]any{key: nested}
		}
		return map[string]any{
			"service": name, "request_id": "job-17", "username": "deploy-bot",
			"client_id": "dashboard-web", "base_url": "https://api.example.org/v2",
			fields[0]: nested,
		}
	}
	input := configuration(value)
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := Text(string(raw)), strings.Replace(string(raw), value, Marker, 1); got != want {
		t.Errorf("%s: %s in JSON text: got %s, want %s", name, path, got, want)
	}
	got, err := Object(input)
	if err != nil {
		t.Fatal(err)
	}
	if want := configuration(Marker); !reflect.DeepEqual(got, want) {
		t.Errorf("%s: %s in object: got %v, want %v", name, path, got, want)
	}
}
