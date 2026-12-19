package main

import (
	"fmt"
	"slices"
	"strings"
)

// Report is the complete serializable output written to results.json and
// rendered to RESULTS.md.
type Report struct {
	GeneratedAt  string                       `json:"generatedAt"`
	Commit       string                       `json:"commit"`
	Machine      MachineInfo                  `json:"machine"`
	Tools        []ToolInfo                   `json:"tools"`
	SkippedTools []SkippedTool                `json:"skippedTools,omitempty"`
	Sets         []SetReport                  `json:"sets"`
	Speed        []SpeedResult                `json:"speed"`
	WorstCases   map[string][]WorstCaseResult `json:"worstCases"`
}

type MachineInfo struct {
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
	GoVersion string `json:"goVersion"`
	NumCPU    int    `json:"numCPU"`
}

// SkippedTool is a tool that was asked for and could not be tried.
type SkippedTool struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

type ToolInfo struct {
	Name           string `json:"name"`
	Module         string `json:"module"`
	Version        string `json:"version"`
	SourceCommit   string `json:"sourceCommit,omitempty"`
	Settings       string `json:"settings"`
	Docs           string `json:"docs"`
	HasObject      bool   `json:"hasObject"`
	OutsideModules int    `json:"outsideModules"`
}

type SetReport struct {
	Name             string                  `json:"name"`
	Source           string                  `json:"source"`
	Module           string                  `json:"module"`
	Version          string                  `json:"version"`
	SourceCommit     string                  `json:"sourceCommit,omitempty"`
	Selection        string                  `json:"selection"`
	Imported         int                     `json:"imported"`
	SecretCases      int                     `json:"secretCases"`
	KeepCases        int                     `json:"keepCases"`
	ObjectCases      int                     `json:"objectCases"`
	Excluded         int                     `json:"excluded"`
	ExcludedByReason map[string]int          `json:"excludedByReason,omitempty"`
	Skipped          bool                    `json:"skipped"`
	SkipReason       string                  `json:"skipReason,omitempty"`
	TextRows         []TextStats             `json:"textRows,omitempty"`
	HeadingTables    []HeadingTable          `json:"headingTables,omitempty"`
	ObjectRows       []ObjectStats           `json:"objectRows,omitempty"`
	Misses           map[string][]MissRecord `json:"-"`
}

type HeadingTable struct {
	Heading string      `json:"heading"`
	Rows    []TextStats `json:"rows"`
}

type TextStats struct {
	Tool          string  `json:"tool"`
	Secrets       int     `json:"secrets"`
	Hidden        int     `json:"hidden"`
	Partly        int     `json:"partly"`
	Shown         int     `json:"shown"`
	NotGraded     int     `json:"notGraded"`
	NamedSecrets  int     `json:"namedSecrets"`
	NamesKept     int     `json:"namesKept"`
	NamesLost     int     `json:"namesLost"`
	HarmlessCases int     `json:"harmlessCases"`
	Changed       int     `json:"changed"`
	ChangedNamed  int     `json:"changedNamed"`
	ChangedOther  int     `json:"changedOther"`
	UnmarkedBytes int     `json:"unmarkedBytes"`
	UnmarkedKept  int     `json:"unmarkedKept"`
	TextLostPct   float64 `json:"textLostPct"`
	Errors        int     `json:"errors"`
}

type ObjectStats struct {
	Tool            string  `json:"tool"`
	Offered         bool    `json:"offered"`
	Secrets         int     `json:"secrets"`
	Hidden          int     `json:"hidden"`
	Partly          int     `json:"partly"`
	Shown           int     `json:"shown"`
	Lost            int     `json:"lost"`
	NotGraded       int     `json:"notGraded"`
	Harmless        int     `json:"harmless"`
	HarmlessChanged int     `json:"harmlessChanged"`
	UnmarkedBytes   int     `json:"unmarkedBytes"`
	UnmarkedKept    int     `json:"unmarkedKept"`
	TextLostPct     float64 `json:"textLostPct"`
	Keys            int     `json:"keys"`
	KeysLost        int     `json:"keysLost"`
	ShapeErrors     int     `json:"shapeErrors"` // added keys, added or lost elements, other types
	Errors          int     `json:"errors"`
}

type MissRecord struct {
	Set      string
	ID       string
	Source   string
	Location string
	Reason   string
	Output   string
}

func renderMarkdown(rep Report) string {
	var b strings.Builder

	b.WriteString("# Redaction Comparison Results\n\n")
	b.WriteString("No overall score is computed. Each tool's own case set favors that tool, and our cases favor our own design goals.\n\n")

	// Metadata.
	b.WriteString("## Environment\n\n")
	fmt.Fprintf(&b, "- **Generated:** %s\n", rep.GeneratedAt)
	fmt.Fprintf(&b, "- **Commit:** `%s`\n", rep.Commit)
	fmt.Fprintf(&b, "- **Machine:** `%s/%s`, `%s`, %d CPUs\n\n", rep.Machine.GOOS, rep.Machine.GOARCH, rep.Machine.GoVersion, rep.Machine.NumCPU)

	// Tools & settings.
	b.WriteString("## Tools, Versions, Settings, and Footprint\n\n")
	b.WriteString("| Tool | Version | Object API | Outside modules | Settings | Docs |\n")
	b.WriteString("|---|---|---|---:|---|---|\n")
	for _, t := range rep.Tools {
		obj := "not offered"
		if t.HasObject {
			obj = "yes"
		}
		deps := fmt.Sprintf("%d", t.OutsideModules)
		if t.OutsideModules < 0 {
			deps = "n/a"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | [docs](%s) |\n",
			t.Name, formatVersion(t.Version, t.SourceCommit), obj, deps, escapeMD(t.Settings), t.Docs)
	}
	b.WriteString("\n")
	for _, t := range rep.SkippedTools {
		fmt.Fprintf(&b, "_Skipped %s: %s_\n\n", t.Name, t.Reason)
	}

	// Corpus import accounting.
	b.WriteString("## Case Sets\n\n")
	b.WriteString("| Set | Version | Imported | Secret cases | Harmless cases | Object cases | Excluded | Notes |\n")
	b.WriteString("|---|---|---:|---:|---:|---:|---:|---|\n")
	for _, s := range rep.Sets {
		note := formatExclusionSummary(s.ExcludedByReason)
		if s.Skipped {
			note = "SKIPPED: " + s.SkipReason
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %d | %s |\n",
			s.Name, formatVersion(s.Version, s.SourceCommit), s.Imported, s.SecretCases, s.KeepCases, s.ObjectCases, s.Excluded, escapeMD(note))
	}
	b.WriteString("\n")

	// One table per case set.
	for _, s := range rep.Sets {
		fmt.Fprintf(&b, "## Set: %s\n\n", s.Name)
		if s.Skipped {
			fmt.Fprintf(&b, "_Skipped: %s_\n\n", s.SkipReason)
			continue
		}
		if s.Selection != "" {
			fmt.Fprintf(&b, "Selection: %s\n\n", s.Selection)
		}
		if note := selfMarkedNote(s); note != "" {
			fmt.Fprintf(&b, "%s\n\n", note)
		}
		if len(s.TextRows) > 0 {
			writeTextTable(&b, s.TextRows)
		}
		if len(s.HeadingTables) > 0 {
			writeHeadings(&b, s.HeadingTables)
		}
		if len(s.ObjectRows) > 0 {
			fmt.Fprintf(&b, "### Objects (%s)\n\n", s.Name)
			b.WriteString("| Tool | Input | Secrets | Hidden | Partly | Shown | Lost | Not graded | Harmless values | Changed | Keys lost | Other changes | Text lost | Errors |\n")
			b.WriteString("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
			for _, row := range s.ObjectRows {
				input := "JSON as text"
				if row.Offered {
					input = "object"
				}
				fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %.2f%% | %d |\n",
					row.Tool, input, row.Secrets, row.Hidden, row.Partly, row.Shown, row.Lost, row.NotGraded, row.Harmless, row.HarmlessChanged, row.KeysLost, row.ShapeErrors, row.TextLostPct, row.Errors)
			}
			b.WriteString("\n")
		}
	}

	// Speed table.
	if len(rep.Speed) > 0 {
		b.WriteString("## Speed\n\n")
		fmt.Fprintf(&b, "Measured single-threaded after corpus runs on a seeded %d-line log sample (klog, logfmt, JSON, HTTP access logs, stack traces; 1 in %d with a made-up secret), both line by line and in successive 64 KB pieces across the whole sample (reported per 64 KB).\n\n", benchLineCount, benchSecretEvery)
		b.WriteString("| Tool | ns/line | Line MB/s | allocs/line | B/line | 64 KB (µs) | 64 KB MB/s | allocs/64 KB | B/64 KB | Errors |\n")
		b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
		for _, sp := range rep.Speed {
			fmt.Fprintf(&b, "| %s | %.0f | %.2f | %s | %s | %.1f | %.2f | %s | %s | %d |\n",
				sp.Tool, sp.NsPerLine, sp.LineMBPerSec, formatAllocs(sp.AllocsLine, 1), formatAllocs(sp.BytesLine, 0),
				sp.ChunkNs/1000.0, sp.ChunkMBPerSec, formatAllocs(sp.AllocsChunk, 1), formatAllocs(sp.BytesChunk, 0), sp.Errors)
		}
		b.WriteString("\n")
	}

	// Worst cases table.
	if len(rep.WorstCases) > 0 {
		b.WriteString("## Worst Cases (5 s limit each)\n\n")
		b.WriteString("| Tool |")
		for _, w := range makeWorstCases() {
			fmt.Fprintf(&b, " %s |", w.Name)
		}
		b.WriteString("\n|---|" + strings.Repeat("---:|", len(makeWorstCases())) + "\n")
		for _, t := range rep.Tools {
			results, ok := rep.WorstCases[t.Name]
			if !ok {
				continue
			}
			fmt.Fprintf(&b, "| %s |", t.Name)
			for _, r := range results {
				fmt.Fprintf(&b, " %s |", formatWorst(r))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	return b.String()
}

func writeTextTable(b *strings.Builder, rows []TextStats) {
	b.WriteString("| Tool | Secrets | Hidden | Partly | Shown | Not graded | Name beside it lost | Harmless cases | Changed | of these: value under a secret's name | of these: other | Text lost | Errors |\n")
	b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, r := range rows {
		fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %.2f%% | %d |\n",
			r.Tool, r.Secrets, r.Hidden, r.Partly, r.Shown, r.NotGraded, r.NamesLost, r.HarmlessCases, r.Changed, r.ChangedNamed, r.ChangedOther, r.TextLostPct, r.Errors)
	}
	b.WriteString("\n")
}

func formatVersion(version, sourceCommit string) string {
	if sourceCommit == "" {
		return "`" + version + "`"
	}
	return "`" + version + "` (src `" + sourceCommit + "`)"
}

// formatAllocs takes a negative number for "not measured".
func formatAllocs(n float64, decimals int) string {
	if n < 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.*f", decimals, n)
}

func formatWorst(w WorstCaseResult) string {
	if w.Name == "" {
		return "—"
	}
	if w.TimedOut {
		return "timeout (>5s)"
	}
	if w.Err != "" {
		return "error"
	}
	return fmt.Sprintf("%.2f ms", w.DurationMs)
}

func formatExclusionSummary(m map[string]int) string {
	if len(m) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s: %d", k, m[k]))
	}
	return strings.Join(parts, "; ")
}

func escapeMD(s string) string {
	return strings.ReplaceAll(s, "|", `\|`)
}

func selfMarkedNote(s SetReport) string {
	switch s.Name {
	case "goredact":
		n := s.ExcludedByReason["no secret span confirmed by goredact"]
		return fmt.Sprintf("Marked secrets come from running goredact (deep profile) on its own examples, so its score here is partly agreement with itself (%s left out because goredact found nothing).", exampleCount(n))
	case "portcullis":
		n := s.ExcludedByReason["no secret span confirmed by portcullis"]
		return fmt.Sprintf("Marked secrets come from running portcullis on its own examples, so its score here is partly agreement with itself (%s left out because portcullis found nothing).", exampleCount(n))
	case "pii-shield":
		n := s.ExcludedByReason["result differs with the default settings"]
		return fmt.Sprintf("PII-Shield itself passes every case here by selection: what its tests expect counts only if it does the same with its default settings (%s left out because it does not).", exampleCount(n))
	default:
		return ""
	}
}

func exampleCount(n int) string {
	if n == 1 {
		return "1 example"
	}
	return fmt.Sprintf("%d examples", n)
}

// writeHeadings writes one line per detector: how many of its secrets each tool
// hides completely.
func writeHeadings(b *strings.Builder, tables []HeadingTable) {
	b.WriteString("### Secrets hidden completely, by kind (ours)\n\n| Kind | Secrets |")
	for _, row := range tables[0].Rows {
		fmt.Fprintf(b, " %s |", row.Tool)
	}
	b.WriteString("\n|---|---:|" + strings.Repeat("---:|", len(tables[0].Rows)) + "\n")
	for _, t := range tables {
		fmt.Fprintf(b, "| %s | %d |", t.Heading, t.Rows[0].Secrets)
		for _, row := range t.Rows {
			fmt.Fprintf(b, " %d |", row.Hidden)
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}
