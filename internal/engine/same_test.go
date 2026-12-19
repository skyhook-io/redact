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

// textShows are the object cases that Text does not hide completely, and why.
// Give Object what is structured.
var textShows = map[string]string{
	"command_and_args":                       "args and command are two lists",
	"command_after_a_wrapper":                "-a in a list tells nothing without the command",
	"default_in_an_argument":                 "-p in a list tells nothing without the command",
	"http_headers":                           "a header with its value in the next line as a list item",
	"lists_under_weak_names":                 "-a in a list tells nothing without the command",
	"command_in_a_command":                   "-a in a list tells nothing without the command",
	"command_lists":                          "-u and -a in a list tell nothing without the command",
	"command_name_as_argument":               "-p in a list tells nothing without the command",
	"helm_values":                            "users and their passwords under passwords:",
	"lists_of_descriptions":                  "the name is that of the list",
	"numbers_after_secret_names":             "the name is that of the list",
	"bundler_and_described_secret":           "db_secret: in text is often the name of one",
	"pairs_in_other_languages":               "other languages are read only right before the value",
	"secret_data_and_stringdata":             "no Secret has objects in its data",
	"secret_with_keys_of_an_external_secret": "data before kind without apiVersion",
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
		shows := ""
		want := forms(t, out)
		for form, text := range forms(t, in) {
			got := Text(text)
			for _, s := range hidden {
				if strings.Count(got, s) > strings.Count(want[form], s) {
					shows = fmt.Sprintf("%s as %s shows %q:\n%s", c.Name, form, s, got)
				}
			}
		}
		if textShows[c.Name] == "" && shows != "" {
			t.Error(shows)
		} else if textShows[c.Name] != "" && shows == "" {
			t.Errorf("%s can be taken out of textShows", c.Name)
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
	return map[string]string{"indented JSON": string(indented), "JSON": string(compact), "YAML": yaml.String()}
}

// compareLeaves collects the strings of in that are Marker in out.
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
		// What is between the parts of out that are left.
		rest, parts := fmt.Sprint(in), strings.Split(fmt.Sprint(out), Marker)
		for i, part := range parts[1:] {
			rest = strings.TrimPrefix(rest, parts[i])
			end := strings.Index(rest, part)
			if part == "" {
				end = len(rest)
			}
			for s := range strings.Lines(rest[:max(end, 0)]) {
				if s = strings.TrimSpace(s); len(s) >= 4 && s != Marker {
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
