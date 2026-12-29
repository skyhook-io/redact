package engine

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/skyhook-io/redact/internal/cases"
)

// textShows are the object cases that Text does not hide completely, with the
// words it shows and why. A word has the form before it if only that one shows it.
// Give Object what is structured.
var textShows = map[string]struct {
	words, why string
}{
	"command_and_args":                   {"YAML:AA YAML:BB123 YAML:demoP4ss YAML:hunter2pw indented:AA indented:BB123 indented:demoP4ss indented:hunter2pw", "multiline lists lose command context"},
	"command_after_a_wrapper":            {"YAML:demoRose42 YAML:demoRose43 indented:demoRose42 indented:demoRose43", "multiline lists lose command context"},
	"default_in_an_argument":             {"YAML:MarbleHorse55 indented:MarbleHorse55", "multiline lists lose command context"},
	"kubectl_create_secret_in_two_lists": {"YAML:Amber44 indented:Amber44", "multiline lists lose command context"},
	"log_lines_in_a_list":                {"river99", "an unquoted value ends at a space"},
	"redis_cli_pass":                     {"YAML:my-redis-pass indented:my-redis-pass", "multiline lists lose command context"},
	"numbers_under_passwords":            {"123456", "users and their passwords under passwords:"},
	"lists_under_weak_names":             {"YAML:aBcd12eF34gH56ijk78LMno YAML:demoRose43 indented:aBcd12eF34gH56ijk78LMno indented:demoRose43", "multiline lists lose command context"},
	"command_in_a_command":               {"YAML:MarbleHorse55 indented:MarbleHorse55", "multiline lists lose command context"},
	"command_lists":                      {"YAML:hunter2 YAML:hunter22 indented:hunter2 indented:hunter22", "multiline lists lose command context"},
	"command_name_as_argument":           {"Orchard42 Rose42! YAML:MySecretPass99 indented:MySecretPass99", "multiline lists lose command context"},
	"helm_values":                        {"hunter2-admin hunter2-reader", "users and their passwords under passwords:"},
	"lists_of_descriptions":              {"hunter2pw", "the name is that of the list"},
	"numbers_after_secret_names":         {"123456", "the name is that of the list"},
	"bundler_and_described_secret":       {"aB3xK9mZ2qP8wL4v", "db_secret: in text is often the name of one"},
	"pairs_in_other_languages":           {"hunter2-prod", "other languages are read only right before the value"},
	"secret_keys_themselves":             {"hunter2hunter", "services and their keys under secretKeys:"},
	"two_defaults":                       {"YAML:${HOST} YAML:and", "only a variable is left"},
	"secret_data_and_stringdata":         {"JSON:1234 JSON:9876 JSON:aHVudGVyMi1rZXk= JSON:admin JSON:not-a-ref-inside-secret indented:9876 indented:aHVudGVyMi1rZXk= indented:not-a-ref-inside-secret", "no Secret has objects in its data"},
	"a_placeholder_does_not_make_a_sibling_key_a_reference": {
		"JSON:insert-your-api-secret-here JSON:your_client_secret indented:insert-your-api-secret-here indented:your_client_secret",
		"quoted examples match the field, but their sibling keys still contain secrets",
	},
	"bearer_template_and_literal_fields": {
		"JSON:your_api_key indented:your_api_key",
		"the quoted example matches the provider field",
	},
	"quoted_example_as_json_and_in_prose": {
		"YAML:your_api_key",
		"Object parses the JSON string in stdout, Text sees an inline quoted example in YAML",
	},
}

// TestSameAsObject writes the object cases as JSON and as the YAML that kubectl
// prints, and checks that Text hides the values that Object hides.
func TestSameAsObject(t *testing.T) {
	all, err := cases.LoadObjects(os.DirFS("../.."), "testdata/objects")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range all {
		in, err := Decode(c.Input)
		if err != nil {
			t.Fatal(err)
		}
		out, err := Object(in)
		if err != nil {
			t.Fatal(err)
		}
		var hidden []string
		compareLeaves(in, out, &hidden)
		shown := map[string][]string{} // word to forms
		want := forms(t, out)
		for form, text := range forms(t, in) {
			got := Text(text)
			for _, s := range hidden {
				if strings.Count(got, s) > strings.Count(want[form], s) && !slices.Contains(shown[s], form) {
					shown[s] = append(shown[s], form)
				}
			}
		}
		var words []string
		for word, in := range shown {
			if len(in) == 3 {
				words = append(words, word)
				continue
			}
			for _, form := range in {
				words = append(words, form+":"+word)
			}
		}
		slices.Sort(words)
		if got := strings.Join(words, " "); got != textShows[c.Name].words {
			t.Errorf("%s: Text shows %q, want %q", c.Name, got, textShows[c.Name].words)
		}
	}
	for name := range textShows {
		if !slices.ContainsFunc(all, func(c cases.Object) bool { return c.Name == name }) {
			t.Errorf("no case is called %s", name)
		}
	}
}

func forms(t *testing.T, v any) map[string]string {
	indented, err := Encode(v, "  ")
	if err != nil {
		t.Fatal(err)
	}
	compact, _ := Encode(v, "")
	var yaml strings.Builder
	writeYAML(&yaml, v, 0)
	return map[string]string{"indented": string(indented), "JSON": string(compact), "YAML": yaml.String()}
}

// compareLeaves collects the words of in that are Marker in out.
func compareLeaves(in, out any, hidden *[]string) {
	switch in := in.(type) {
	case map[string]any:
		for k, v := range in {
			compareLeaves(v, out.(map[string]any)[k], hidden)
		}
	case []any:
		for i, v := range in {
			compareLeaves(v, out.([]any)[i], hidden)
		}
	default:
		if s, ok := in.(string); ok && looksLikeJSONContainer(s) {
			a, err := Decode([]byte(s))
			b, err2 := Decode([]byte(out.(string)))
			if err == nil && err2 == nil {
				compareLeaves(a, b, hidden)
				return
			}
		}
		// What is between the parts of out that are left.
		rest, parts := fmt.Sprint(in), strings.Split(fmt.Sprint(out), Marker)
		for i, part := range parts[1:] {
			rest = strings.TrimPrefix(rest, parts[i])
			end := strings.Index(rest, part)
			if part == "" {
				end = len(rest)
			}
			for _, s := range strings.Fields(rest[:max(end, 0)]) {
				if len(s) >= 2 && s != Marker {
					*hidden = append(*hidden, s)
				}
			}
			rest = rest[max(end, 0):]
		}
	}
}

func writeYAML(b *strings.Builder, v any, indent int) {
	pad := strings.Repeat("  ", indent)
	child := func(v any, inList bool) {
		switch x := v.(type) {
		case map[string]any:
			if len(x) == 0 {
				b.WriteString(" {}\n")
			} else if inList {
				var item strings.Builder
				writeYAML(&item, x, indent+1)
				b.WriteString(" " + strings.TrimPrefix(item.String(), pad+"  "))
			} else {
				b.WriteString("\n")
				writeYAML(b, x, indent+1)
			}
		case []any:
			if len(x) == 0 {
				b.WriteString(" []\n")
			} else if inList {
				var item strings.Builder
				writeYAML(&item, x, indent+1)
				b.WriteString(" " + strings.TrimPrefix(item.String(), pad+"  "))
			} else {
				b.WriteString("\n")
				writeYAML(b, x, indent) // kubectl does not indent lists
			}
		case string:
			switch {
			case strings.Contains(x, "\n"):
				b.WriteString(" |\n")
				for line := range strings.Lines(x) {
					b.WriteString(pad + "  " + strings.TrimSuffix(line, "\n") + "\n")
				}
			case x == "" || strings.ContainsAny(x[:1], "-{}[]&*!|>'\"%@`#,?: ") && !(x[0] == '-' && len(x) > 1 && x[1] != ' ') || strings.Contains(x, ": ") || strings.Contains(x, " #") || strings.Trim(x, "0123456789.") == "" || x == "true" || x == "false" || x == "null":
				b.WriteString(" '" + strings.ReplaceAll(x, "'", "''") + "'\n")
			default:
				b.WriteString(" " + x + "\n")
			}
		case nil:
			b.WriteString(" null\n")
		default:
			fmt.Fprintf(b, " %v\n", x)
		}
	}
	switch x := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			b.WriteString(pad + k + ":")
			child(x[k], false)
		}
	case []any:
		for _, e := range x {
			b.WriteString(pad + "-")
			child(e, true)
		}
	}
}
