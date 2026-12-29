package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/skyhook-io/redact/compare"
	"github.com/skyhook-io/redact/compare/corpus"
	"github.com/skyhook-io/redact/compare/grade"
)

type srcFlag map[string]string

func (f srcFlag) String() string {
	var parts []string
	for k, v := range f {
		parts = append(parts, k+"="+v)
	}
	slices.Sort(parts)
	return strings.Join(parts, ",")
}

func (f srcFlag) Set(val string) error {
	name, dir, ok := strings.Cut(val, "=")
	if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(dir) == "" {
		return fmt.Errorf("expected name=dir, got %q", val)
	}
	f[strings.TrimSpace(name)] = strings.TrimSpace(dir)
	return nil
}

func main() {
	sources := srcFlag{}
	outFlag := flag.String("out", "", "output directory for results.json and RESULTS.md (default: compare/results)")
	setsFlag := flag.String("sets", "", "comma-separated corpus sets to run (default: all)")
	toolsFlag := flag.String("tools", "", "comma-separated tool names to run (default: all)")
	missesFlag := flag.String("misses", "", "print every failed case (id, source, output) for this tool")
	logsFlag := flag.String("logs", "", "run on private log files in dir and print counts per tool only (never content)")
	logsJSON := flag.String("logs-json", "", "with -logs, write aggregate counts to this JSON file")
	pythonFlag := flag.String("python", "python3", "interpreter for tools written in Python")
	internalWorstTool := flag.String("internal-worst-tool", "", "")
	internalWorstCase := flag.String("internal-worst-case", "", "")
	flag.Var(sources, "src", "override source checkout directory as name=dir (repeatable)")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage of %s:\n", os.Args[0])
		flag.VisitAll(func(f *flag.Flag) {
			if strings.HasPrefix(f.Name, "internal-") {
				return
			}
			fmt.Fprintf(flag.CommandLine.Output(), "  -%s\n\t%s\n", f.Name, f.Usage)
		})
	}
	flag.Parse()

	opts := compare.Options{Sources: sources, Python: *pythonFlag}

	if *internalWorstTool != "" || *internalWorstCase != "" {
		if err := runWorstCaseChild(*internalWorstTool, *internalWorstCase, opts); err != nil {
			fatalf("worst case child: %v", err)
		}
		return
	}

	selectedToolNames, err := parseToolsFlag(*toolsFlag, *missesFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}
	wantedSets, err := parseSetsFlag(*setsFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}

	compareDir, repoRoot, err := locateDirs()
	if err != nil {
		fatalf("locate repo directories: %v", err)
	}

	outDir := *outFlag
	if outDir == "" {
		outDir = filepath.Join(compareDir, "results")
	}

	tools, skippedTools, err := setupTools(selectedToolNames, opts)
	if err != nil {
		fatalf("setup tools: %v", err)
	}
	for _, s := range skippedTools {
		fmt.Fprintf(os.Stderr, "Skipped %s: %s\n", s.Name, s.Reason)
	}
	if len(tools) == 0 || slices.ContainsFunc(skippedTools, func(s SkippedTool) bool { return s.Name == *missesFlag }) {
		os.Exit(1)
	}

	if *logsFlag != "" {
		if err := runPrivateLogs(*logsFlag, *logsJSON, tools); err != nil {
			fatalf("logs: %v", err)
		}
		return
	}

	sets, err := corpus.Load(corpus.Options{
		RepoRoot:   repoRoot,
		CompareDir: compareDir,
		Sources:    sources,
		Sets:       wantedSets,
	})
	if err != nil {
		fatalf("load corpora: %v", err)
	}

	// Evaluate all corpora in parallel across available cores.
	setReports := runCorporaParallel(sets, tools, *missesFlag)

	if *missesFlag != "" {
		if !printMisses(setReports, *missesFlag) {
			fatalf("no set could be tried")
		}
		return
	}

	// Timing runs alone afterwards on a single goroutine, in rounds so that
	// another program slowing the machine down does not hit one tool only. The
	// best round of each tool counts.
	lines := generateLogSample()
	chunks := make64KBChunks(lines)
	worstInputs := makeWorstCases()

	speedResults := make([]SpeedResult, len(tools))
	worstResults := make(map[string][]WorstCaseResult, len(tools))
	for range speedRounds {
		for i, tool := range tools {
			speedResults[i] = speedResults[i].best(runSpeedBench(tool, lines, chunks))
		}
	}

	exe, err := os.Executable()
	if err != nil {
		fatalf("resolve executable: %v", err)
	}

	// Run each worst case in a child process killed at the limit so a timed-out
	// tool cannot keep running and disturb subsequent measurements.
	setupArgs := []string{"-python", *pythonFlag}
	for name, dir := range sources {
		setupArgs = append(setupArgs, "-src", name+"="+dir)
	}
	for _, tool := range tools {
		for _, wc := range worstInputs {
			worstResults[tool.Name] = append(worstResults[tool.Name], runWorstCase(exe, tool, wc, setupArgs))
		}
	}

	toolInfos := make([]ToolInfo, 0, len(tools))
	for _, tool := range tools {
		var commit string
		if tool.Version != "" {
			commit = gitCommit(sources[tool.Name])
		}
		toolInfos = append(toolInfos, ToolInfo{
			Name:           tool.Name,
			Module:         tool.Module,
			Version:        cmp.Or(tool.Version, compare.ModuleVersion(tool.Module)),
			SourceCommit:   commit,
			Settings:       tool.Settings,
			Docs:           tool.Docs,
			HasObject:      tool.Object != nil,
			OutsideModules: compare.OutsideModuleCount(compareDir, compare.ToolPackage(tool.Name)),
		})
	}

	rep := Report{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Commit:      gitCommit(repoRoot),
		Machine: MachineInfo{
			GOOS:      runtime.GOOS,
			GOARCH:    runtime.GOARCH,
			GoVersion: runtime.Version(),
			NumCPU:    runtime.NumCPU(),
		},
		Tools:        toolInfos,
		SkippedTools: skippedTools,
		Sets:         setReports,
		Speed:        speedResults,
		WorstCases:   worstResults,
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fatalf("mkdir %s: %v", outDir, err)
	}
	jsonBytes, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		fatalf("marshal results.json: %v", err)
	}
	jsonPath := filepath.Join(outDir, "results.json")
	if err := os.WriteFile(jsonPath, append(jsonBytes, '\n'), 0o644); err != nil {
		fatalf("write %s: %v", jsonPath, err)
	}
	mdPath := filepath.Join(outDir, "RESULTS.md")
	if err := os.WriteFile(mdPath, []byte(renderMarkdown(rep)), 0o644); err != nil {
		fatalf("write %s: %v", mdPath, err)
	}

	fmt.Printf("Wrote %s and %s\n", jsonPath, mdPath)
}

// setupTools sets up the named tools, and returns those that opts does not
// suffice for with the reason.
func setupTools(names []string, opts compare.Options) ([]compare.Tool, []SkippedTool, error) {
	var tools []compare.Tool
	var skipped []SkippedTool
	for _, name := range names {
		tool, err := compare.SetupOne(name, opts)
		if skip := (*compare.SkipError)(nil); errors.As(err, &skip) {
			skipped = append(skipped, SkippedTool{Name: name, Reason: skip.Reason})
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		tools = append(tools, tool)
	}
	return tools, skipped, nil
}

func runCorporaParallel(sets []corpus.Set, tools []compare.Tool, missesTool string) []SetReport {
	reports := make([]SetReport, len(sets))
	workers := max(runtime.GOMAXPROCS(0), 1)

	for si, s := range sets {
		sr := SetReport{
			Name:             s.Name,
			Source:           s.Source,
			Module:           s.Module,
			Version:          s.Version,
			SourceCommit:     s.SourceCommit,
			Selection:        s.Selection,
			Imported:         s.Imported,
			ObjectCases:      len(s.Objects),
			Excluded:         s.Excluded,
			ExcludedByReason: s.ExcludedByReason,
			Skipped:          s.Skipped,
			SkipReason:       s.SkipReason,
			Misses:           map[string][]MissRecord{},
		}
		for _, c := range s.Text {
			if c.Keep {
				sr.KeepCases++
			} else {
				sr.SecretCases++
			}
		}
		if s.Skipped {
			reports[si] = sr
			continue
		}

		// Evaluate text cases in parallel across tools and cases.
		if len(s.Text) > 0 {
			meta := make([]textCaseMeta, len(s.Text))
			for ci, c := range s.Text {
				n, keep := grade.CountText(c.Text, c.Secrets)
				meta[ci] = textCaseMeta{secrets: n, keep: keep, plain: c.Label == corpus.LabelPlain}
			}

			type textCell struct {
				res grade.TextResult
				out string
			}
			grid := make([][]textCell, len(tools))
			for ti := range tools {
				grid[ti] = make([]textCell, len(s.Text))
			}

			type job struct{ ti, ci int }
			jobs := make(chan job, workers*4)
			var wg sync.WaitGroup
			for range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for j := range jobs {
						tool := tools[j.ti]
						c := s.Text[j.ci]
						out, err := callTextSafe(tool, c.Text)
						gr := grade.GradeText(c.Text, c.Secrets, out, err)
						cell := textCell{res: gr}
						if missesTool == tool.Name && gr.Failed() {
							cell.out = out
						}
						grid[j.ti][j.ci] = cell
					}
				}()
			}
			for ti := range tools {
				for ci := range s.Text {
					jobs <- job{ti: ti, ci: ci}
				}
			}
			close(jobs)
			wg.Wait()

			sr.TextRows = make([]TextStats, len(tools))
			for ti, tool := range tools {
				var agg TextStats
				agg.Tool = tool.Name
				for ci, c := range s.Text {
					cell := grid[ti][ci]
					addTextResult(&agg, meta[ci], cell.res)
					if missesTool == tool.Name && cell.res.Failed() {
						sr.Misses[tool.Name] = append(sr.Misses[tool.Name], MissRecord{
							Set:      s.Name,
							ID:       c.ID,
							Source:   c.Source,
							Location: c.Location,
							Reason:   summarizeTextFailure(cell.res),
							Output:   cell.out,
						})
					}
				}
				finalizeTextStats(&agg)
				sr.TextRows[ti] = agg
			}

			// Per-heading breakdown for ours.
			if s.Name == "ours" {
				var headings []string
				byHeading := map[string][]int{}
				for ci, c := range s.Text {
					if _, ok := byHeading[c.RuleID]; !ok {
						headings = append(headings, c.RuleID)
					}
					byHeading[c.RuleID] = append(byHeading[c.RuleID], ci)
				}
				slices.Sort(headings)
				for _, h := range headings {
					ht := HeadingTable{Heading: h, Rows: make([]TextStats, len(tools))}
					for ti, tool := range tools {
						var agg TextStats
						agg.Tool = tool.Name
						for _, ci := range byHeading[h] {
							addTextResult(&agg, meta[ci], grid[ti][ci].res)
						}
						finalizeTextStats(&agg)
						ht.Rows[ti] = agg
					}
					sr.HeadingTables = append(sr.HeadingTables, ht)
				}
			}
		}

		// Evaluate object cases. Count secrets and harmless values once so
		// every tool has the same denominators even when a case errors.
		if len(s.Objects) > 0 {
			objCounts := make([]grade.ObjectCounts, len(s.Objects))
			var totalObj grade.ObjectCounts
			for oi, oc := range s.Objects {
				c, cerr := grade.CountObject(oc.Input, oc.Want)
				if cerr == nil {
					objCounts[oi] = c
					totalObj.Secrets += c.Secrets
					totalObj.Harmless += c.Harmless
					totalObj.Keys += c.Keys
				}
			}

			sr.ObjectRows = make([]ObjectStats, len(tools))
			for ti, tool := range tools {
				osStat := ObjectStats{
					Tool:     tool.Name,
					Offered:  tool.Object != nil,
					Secrets:  totalObj.Secrets,
					Harmless: totalObj.Harmless,
					Keys:     totalObj.Keys,
				}
				for oi, oc := range s.Objects {
					inVal, derr := grade.DecodeJSON(oc.Input)
					var got any
					var err error
					if derr != nil {
						err = derr
					} else {
						got, err = callObjectSafe(tool, inVal)
					}
					res := grade.GradeObject(oc.Input, oc.Want, got, err)
					if res.Err != nil {
						osStat.Errors++
						osStat.NotGraded += objCounts[oi].Secrets
					} else {
						osStat.Hidden += res.Hidden
						osStat.Partly += res.Partly
						osStat.Shown += res.Shown
						osStat.Lost += res.Lost
						osStat.HarmlessChanged += res.HarmlessChanged
						osStat.UnmarkedBytes += res.UnmarkedBytes
						osStat.UnmarkedKept += res.UnmarkedKept
						osStat.KeysLost += res.KeysLost
						osStat.ShapeErrors += res.ExtraKeys + res.ExtraElements + res.ElementsLost + res.KindMismatch
					}
					if missesTool == tool.Name && res.Failed() {
						outBytes, _ := json.Marshal(got)
						reason := strings.Join(res.Misses, "; ")
						if res.Err != nil {
							reason = "error: " + res.Err.Error()
						}
						sr.Misses[tool.Name] = append(sr.Misses[tool.Name], MissRecord{
							Set:      s.Name + "/objects",
							ID:       oc.ID,
							Source:   oc.Source,
							Location: oc.Location,
							Reason:   reason,
							Output:   string(outBytes),
						})
					}
				}
				if osStat.UnmarkedBytes > 0 {
					osStat.TextLostPct = 100.0 * float64(osStat.UnmarkedBytes-osStat.UnmarkedKept) / float64(osStat.UnmarkedBytes)
				}
				sr.ObjectRows[ti] = osStat
			}
		}

		reports[si] = sr
	}

	return reports
}

func callTextSafe(tool compare.Tool, in string) (out string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return tool.Text(in)
}

func callObjectSafe(tool compare.Tool, in any) (out any, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	if tool.Object != nil {
		return tool.Object(in)
	}
	// What a user of a tool for text would do.
	var doc strings.Builder
	enc := json.NewEncoder(&doc)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(in); err != nil {
		return nil, err
	}
	text, err := tool.Text(doc.String())
	if err != nil {
		return nil, err
	}
	out, err = grade.DecodeJSON([]byte(text))
	if err != nil {
		return nil, errors.New("the result is no longer valid JSON")
	}
	return out, nil
}

type textCaseMeta struct {
	secrets int
	keep    bool
	plain   bool // labelled as having nothing like a credential in it
}

func addTextResult(agg *TextStats, c textCaseMeta, r grade.TextResult) {
	if c.keep {
		agg.HarmlessCases++
		if c.plain {
			agg.PlainCases++
		}
		if r.Err != nil {
			agg.Errors++
			return
		}
		if r.Changed {
			agg.Changed++
			if c.plain {
				agg.ChangedPlain++
			}
		}
		return
	}
	agg.Secrets += c.secrets
	if r.Err != nil {
		agg.Errors++
		agg.NotGraded += c.secrets
		return
	}
	agg.UnmarkedBytes += r.UnmarkedBytes
	agg.UnmarkedKept += r.UnmarkedKept
	for _, s := range r.Secrets {
		switch s.Status {
		case grade.StatusHidden:
			agg.Hidden++
		case grade.StatusPartly:
			agg.Partly++
		case grade.StatusShown:
			agg.Shown++
		}
		if s.HasName {
			agg.NamedSecrets++
			if s.NameKept {
				agg.NamesKept++
			} else {
				agg.NamesLost++
			}
		}
	}
}

func finalizeTextStats(agg *TextStats) {
	if agg.UnmarkedBytes > 0 {
		agg.TextLostPct = 100.0 * float64(agg.UnmarkedBytes-agg.UnmarkedKept) / float64(agg.UnmarkedBytes)
	}
}

func summarizeTextFailure(r grade.TextResult) string {
	if r.Err != nil {
		return "error: " + r.Err.Error()
	}
	if r.Keep {
		return "harmless case changed"
	}
	var parts []string
	shown, partly, nameLost := 0, 0, 0
	for _, s := range r.Secrets {
		switch s.Status {
		case grade.StatusShown:
			shown++
		case grade.StatusPartly:
			partly++
		}
		if s.HasName && !s.NameKept {
			nameLost++
		}
	}
	if shown > 0 {
		parts = append(parts, fmt.Sprintf("shown=%d", shown))
	}
	if partly > 0 {
		parts = append(parts, fmt.Sprintf("partly=%d", partly))
	}
	if nameLost > 0 {
		parts = append(parts, fmt.Sprintf("name_lost=%d", nameLost))
	}
	return strings.Join(parts, ",")
}

// printMisses reports whether any case was tried.
func printMisses(reports []SetReport, toolName string) bool {
	total := 0
	tried := false
	for _, sr := range reports {
		if sr.Skipped {
			fmt.Printf("Skipped %s: %s\n", sr.Name, sr.SkipReason)
			continue
		}
		tried = true
		misses := sr.Misses[toolName]
		for _, m := range misses {
			total++
			fmt.Printf("[%s] id=%s source=%s (%s) reason=%s output=%q\n",
				m.Set, m.ID, m.Source, m.Location, m.Reason, m.Output)
		}
	}
	fmt.Printf("Total misses for %s: %d\n", toolName, total)
	return tried
}

// runPrivateLogs scans every regular file under dir line by line with each tool
// and prints only aggregate counts per tool, never log content or rule ids.
func runPrivateLogs(dir, output string, tools []compare.Tool) error {
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	slices.Sort(files)

	type logStats struct {
		Lines   int `json:"lines"`
		Changed int `json:"changed"`
		Errors  int `json:"errors"`
		dur     time.Duration
	}
	stats := make([]logStats, len(tools))

	for _, fpath := range files {
		f, err := os.Open(fpath)
		if err != nil {
			return err
		}
		reader := bufio.NewReaderSize(f, 64*1024)
		for {
			line, rerr := reader.ReadString('\n')
			if len(line) > 0 {
				trimmed := strings.TrimRight(line, "\r\n")
				for ti, tool := range tools {
					elapsed := tool.Stopwatch()
					out, err := callTextSafe(tool, trimmed)
					stats[ti].dur += elapsed()
					stats[ti].Lines++
					if err != nil {
						stats[ti].Errors++
					} else if out != trimmed {
						stats[ti].Changed++
					}
				}
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				f.Close()
				return rerr
			}
		}
		f.Close()
	}

	summary := make(map[string]logStats)
	fmt.Printf("Private logs summary (%d files):\n", len(files))
	fmt.Printf("%-15s %10s %10s %8s %8s %10s\n", "Tool", "Lines", "Changed", "Pct", "Errors", "Time")
	for ti, tool := range tools {
		st := stats[ti]
		summary[tool.Name] = st
		pct := 0.0
		if st.Lines > 0 {
			pct = 100.0 * float64(st.Changed) / float64(st.Lines)
		}
		fmt.Printf("%-15s %10d %10d %7.2f%% %8d %10s\n",
			tool.Name, st.Lines, st.Changed, pct, st.Errors, st.dur.Round(time.Millisecond))
	}
	if output != "" {
		data, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(output, data, 0600)
	}
	return nil
}

func parseSetsFlag(setsFlag string) ([]string, error) {
	if strings.TrimSpace(setsFlag) == "" {
		return nil, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, s := range strings.Split(setsFlag, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !corpus.IsValidSetName(s) {
			return nil, fmt.Errorf("unknown set %q (valid sets: %s)", s, strings.Join(corpus.AllSetNames, ", "))
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

func parseToolsFlag(toolsFlag, missesFlag string) ([]string, error) {
	want := map[string]bool{}
	if strings.TrimSpace(toolsFlag) != "" {
		for _, t := range strings.Split(toolsFlag, ",") {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			if !compare.IsValidToolName(t) {
				return nil, fmt.Errorf("unknown tool %q (valid tools: %s)", t, strings.Join(compare.AllToolNames, ", "))
			}
			want[t] = true
		}
	}
	if m := strings.TrimSpace(missesFlag); m != "" {
		if !compare.IsValidToolName(m) {
			return nil, fmt.Errorf("unknown tool %q (valid tools: %s)", m, strings.Join(compare.AllToolNames, ", "))
		}
		want[m] = true
	}
	if len(want) == 0 {
		return slices.Clone(compare.AllToolNames), nil
	}
	out := make([]string, 0, len(want))
	for _, name := range compare.AllToolNames {
		if want[name] {
			out = append(out, name)
		}
	}
	return out, nil
}

func locateDirs() (compareDir, repoRoot string, err error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", "", err
	}
	// Running from compare/ (or a subdirectory of compare/).
	for dir := wd; ; dir = filepath.Dir(dir) {
		if data, rerr := os.ReadFile(filepath.Join(dir, "go.mod")); rerr == nil {
			firstLine, _, _ := strings.Cut(string(data), "\n")
			if strings.Contains(firstLine, "github.com/skyhook-io/redact/compare") {
				return dir, filepath.Dir(dir), nil
			}
			if strings.Contains(firstLine, "github.com/skyhook-io/redact") {
				return filepath.Join(dir, "compare"), dir, nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return wd, wd, nil
		}
	}
}

func gitCommit(repoRoot string) string {
	cmd := exec.Command("git", "rev-parse", "--short", "HEAD")
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
