package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skyhook-io/redact/compare"
	"github.com/skyhook-io/redact/compare/corpus"
)

func TestConsistentDenominatorsAndNotGraded(t *testing.T) {
	sec1 := "password=demoSecret1"
	sec2 := "a=demoSecret2 b=demoSecret3"
	set := corpus.Set{
		Name: "synth",
		Text: []corpus.Case{
			{
				ID:      "t1",
				Text:    sec1,
				Secrets: []corpus.Span{{Start: 9, End: len(sec1)}},
			},
			{
				ID:   "t2",
				Text: sec2,
				Secrets: []corpus.Span{
					{Start: 2, End: 13},
					{Start: 16, End: 27},
				},
			},
			{ID: "k1", Text: "status=ok", Keep: true},
			{ID: "k2", Text: "API_KEY=short", Keep: true},
		},
		Objects: []corpus.ObjectCase{
			{
				ID:    "o1",
				Input: json.RawMessage(`{"name":"api","password":"demoSecret1"}`),
				Want:  json.RawMessage(`{"name":"api","password":"[REDACTED]"}`),
			},
			{
				ID:    "o2",
				Input: json.RawMessage(`{"host":"db","a":"demoSecret2","b":"demoSecret3","c":"demoSecret4","ok":1}`),
				Want:  json.RawMessage(`{"host":"db","a":"[REDACTED]","b":"[REDACTED]","c":"[REDACTED]","ok":1}`),
			},
		},
	}

	goodTool := compare.Tool{
		Name: "good",
		Text: func(s string) (string, error) {
			for _, sec := range []string{"demoSecret1", "demoSecret2", "demoSecret3", "demoSecret4"} {
				s = strings.ReplaceAll(s, sec, "[REDACTED]")
			}
			return s, nil
		},
		Object: func(v any) (any, error) {
			b, _ := json.Marshal(v)
			s := string(b)
			for _, sec := range []string{"demoSecret1", "demoSecret2", "demoSecret3", "demoSecret4"} {
				s = strings.ReplaceAll(s, sec, "[REDACTED]")
			}
			var out any
			_ = json.Unmarshal([]byte(s), &out)
			return out, nil
		},
	}

	flakyTool := compare.Tool{
		Name: "flaky",
		Text: func(s string) (string, error) {
			if s == sec2 || s == "status=ok" {
				return "", errors.New("boom")
			}
			return goodTool.Text(s)
		},
		Object: func(v any) (any, error) {
			m, ok := v.(map[string]any)
			if ok {
				if _, hasHost := m["host"]; hasHost {
					return nil, errors.New("bad json")
				}
			}
			return goodTool.Object(v)
		},
	}

	reports := runCorporaParallel([]corpus.Set{set}, []compare.Tool{goodTool, flakyTool}, "")
	sr := reports[0]

	if len(sr.TextRows) != 2 {
		t.Fatalf("got %d text rows, want 2", len(sr.TextRows))
	}
	goodT, flakyT := sr.TextRows[0], sr.TextRows[1]
	if goodT.Secrets != 3 || flakyT.Secrets != 3 {
		t.Errorf("text Secrets denominators differ: good=%d flaky=%d, want 3", goodT.Secrets, flakyT.Secrets)
	}
	if goodT.HarmlessCases != 2 || flakyT.HarmlessCases != 2 {
		t.Errorf("text HarmlessCases differ: good=%d flaky=%d, want 2", goodT.HarmlessCases, flakyT.HarmlessCases)
	}
	if flakyT.NotGraded != 2 || flakyT.Hidden != 1 || flakyT.Errors != 2 {
		t.Errorf("flaky text stats = %+v, want Hidden=1 NotGraded=2 Errors=2", flakyT)
	}
	if flakyT.Hidden+flakyT.Partly+flakyT.Shown+flakyT.NotGraded != flakyT.Secrets {
		t.Errorf("flaky text secret buckets do not sum to Secrets: %+v", flakyT)
	}

	if len(sr.ObjectRows) != 2 {
		t.Fatalf("got %d object rows, want 2", len(sr.ObjectRows))
	}
	goodO, flakyO := sr.ObjectRows[0], sr.ObjectRows[1]
	if goodO.Secrets != 4 || flakyO.Secrets != 4 {
		t.Errorf("object Secrets denominators differ: good=%d flaky=%d, want 4", goodO.Secrets, flakyO.Secrets)
	}
	if goodO.Harmless != 3 || flakyO.Harmless != 3 {
		t.Errorf("object Harmless denominators differ: good=%d flaky=%d, want 3", goodO.Harmless, flakyO.Harmless)
	}
	if flakyO.NotGraded != 3 || flakyO.Hidden != 1 || flakyO.Errors != 1 {
		t.Errorf("flaky object stats = %+v, want Hidden=1 NotGraded=3 Errors=1", flakyO)
	}
	if flakyO.Hidden+flakyO.Partly+flakyO.Shown+flakyO.Lost+flakyO.NotGraded != flakyO.Secrets {
		t.Errorf("flaky object secret buckets do not sum to Secrets: %+v", flakyO)
	}

	md := renderMarkdown(Report{Sets: reports})
	if !strings.Contains(md, "| Not graded |") {
		t.Errorf("markdown missing Not graded column:\n%s", md)
	}
	if !strings.Contains(md, "| Lost | Not graded |") {
		t.Errorf("markdown object table missing Lost / Not graded columns:\n%s", md)
	}
	if !strings.Contains(md, "| Other changes | Text lost | Errors |") {
		t.Errorf("markdown object table missing Text lost column:\n%s", md)
	}
}

func TestChangedThreeColumns(t *testing.T) {
	set := corpus.Set{
		Name: "keep-only",
		Text: []corpus.Case{
			{ID: "k1", Text: "unchanged harmless line", Keep: true},
			{ID: "k2", Text: "API_KEY=not-a-valid-key-123", Keep: true},
			{ID: "k3", Text: "status=ok request_id=abc123", Keep: true},
		},
	}
	tool := compare.Tool{
		Name: "overzealous",
		Text: func(s string) (string, error) {
			if strings.HasPrefix(s, "unchanged") {
				return s, nil
			}
			return "[REDACTED]", nil
		},
	}

	reports := runCorporaParallel([]corpus.Set{set}, []compare.Tool{tool}, "")
	row := reports[0].TextRows[0]
	if row.HarmlessCases != 3 || row.Changed != 2 || row.ChangedNamed != 1 || row.ChangedOther != 1 {
		t.Fatalf("got %+v, want HarmlessCases=3 Changed=2 ChangedNamed=1 ChangedOther=1", row)
	}

	rep := Report{
		Tools: []ToolInfo{{Name: "overzealous", Version: "v1.0.0", Settings: "default", Docs: "https://example.com"}},
		Sets:  reports,
	}
	md := renderMarkdown(rep)
	wantHeader := "| Harmless cases | Changed | of these: value under a secret's name | of these: other |"
	if !strings.Contains(md, wantHeader) {
		t.Errorf("markdown missing Harmless cases and three Changed columns %q:\n%s", wantHeader, md)
	}
	if strings.Contains(md, "Harmless lines") {
		t.Errorf("markdown should not call harmless cases 'Harmless lines':\n%s", md)
	}
	if strings.Contains(md, "| Setup |") {
		t.Errorf("markdown should not include non-comparable Setup column:\n%s", md)
	}
	if !strings.Contains(md, "| 3 | 2 | 1 | 1 |") {
		t.Errorf("markdown row does not show 3 harmless, 2 changed, 1 named, 1 other:\n%s", md)
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"harmlessCases":3`) || strings.Contains(string(raw), "harmlessLines") {
		t.Errorf("JSON should use harmlessCases, not harmlessLines: %s", raw)
	}
	if strings.Contains(string(raw), "setupMs") {
		t.Errorf("JSON should not include setupMs: %s", raw)
	}
}

// TestWorstCaseHelperProcess acts as a child binary for testing subprocess
// timeout killing and internal measurement.
func TestWorstCaseHelperProcess(t *testing.T) {
	mode := os.Getenv("COMPARE_WORST_HELPER_MODE")
	if mode == "" {
		return
	}
	switch mode {
	case "hang":
		markerPath := os.Getenv("COMPARE_WORST_HELPER_FILE")
		_, _ = os.Stdout.WriteString("READY\n")
		for {
			f, err := os.OpenFile(markerPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if err == nil {
				_, _ = f.WriteString("tick\n")
				_ = f.Close()
			}
			time.Sleep(15 * time.Millisecond)
		}
	case "slow-startup":
		time.Sleep(150 * time.Millisecond)
		_, _ = os.Stdout.WriteString("READY\n")
		t0 := time.Now()
		time.Sleep(10 * time.Millisecond)
		dur := time.Since(t0)
		_ = json.NewEncoder(os.Stdout).Encode(WorstCaseResult{
			Name:       "sample",
			Bytes:      10,
			DurationMs: float64(dur.Microseconds()) / 1000.0,
		})
		os.Exit(0)
	}
}

func TestWorstCaseSubprocessKillAndTiming(t *testing.T) {
	wc := WorstCaseInput{Name: "sample", Text: "0123456789"}

	t.Run("kills child at limit", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "heartbeat")
		t.Setenv("COMPARE_WORST_HELPER_MODE", "hang")
		t.Setenv("COMPARE_WORST_HELPER_FILE", marker)

		res := runWorstCaseSubprocess(os.Args[0], []string{"-test.run=^TestWorstCaseHelperProcess$"}, wc, 120*time.Millisecond)
		if !res.TimedOut {
			t.Fatalf("expected TimedOut=true, got %+v", res)
		}
		info1, err := os.Stat(marker)
		if err != nil {
			t.Fatalf("marker file missing: %v", err)
		}
		time.Sleep(120 * time.Millisecond)
		info2, err := os.Stat(marker)
		if err != nil {
			t.Fatalf("marker file stat after wait: %v", err)
		}
		if info2.Size() != info1.Size() {
			t.Errorf("child kept running after timeout: file grew from %d to %d bytes", info1.Size(), info2.Size())
		}
	})

	t.Run("does not count process startup in measurement", func(t *testing.T) {
		t.Setenv("COMPARE_WORST_HELPER_MODE", "slow-startup")

		res := runWorstCaseSubprocess(os.Args[0], []string{"-test.run=^TestWorstCaseHelperProcess$"}, wc, 200*time.Millisecond)
		if res.TimedOut || res.Err != "" {
			t.Fatalf("unexpected failure: %+v", res)
		}
		if res.DurationMs >= 100 {
			t.Errorf("DurationMs = %.2f, want < 100 (150ms startup must not be counted)", res.DurationMs)
		}
	})
}

func TestCLIValidationAndHiddenWorstFlag(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "compare-bin")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build compare: %v\n%s", err, out)
	}

	t.Run("invalid sets exits 2 with valid list", func(t *testing.T) {
		for _, bad := range []string{"does-not-exist", "flare-redact-mask"} {
			cmd := exec.Command(bin, "-sets", bad)
			out, err := cmd.CombinedOutput()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 2 {
				t.Fatalf("-sets %s: err=%v, want exit 2\n%s", bad, err, out)
			}
			msg := string(out)
			if !strings.Contains(msg, bad) || !strings.Contains(msg, "ours") || !strings.Contains(msg, "flare-redact") {
				t.Errorf("-sets %s output missing bad name or valid list: %q", bad, msg)
			}
		}
	})

	t.Run("invalid tools exits 2 with valid list", func(t *testing.T) {
		cmd := exec.Command(bin, "-tools", "redact,nope")
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 {
			t.Fatalf("-tools redact,nope: err=%v, want exit 2\n%s", err, out)
		}
		msg := string(out)
		if !strings.Contains(msg, "nope") || !strings.Contains(msg, "flare-redact-mask") {
			t.Errorf("-tools output missing bad name or valid list: %q", msg)
		}
	})

	t.Run("invalid misses exits 2 with valid list", func(t *testing.T) {
		cmd := exec.Command(bin, "-misses", "nope")
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 {
			t.Fatalf("-misses nope: err=%v, want exit 2\n%s", err, out)
		}
		msg := string(out)
		if !strings.Contains(msg, "nope") || !strings.Contains(msg, "redact") {
			t.Errorf("-misses output missing bad name or valid list: %q", msg)
		}
	})

	t.Run("hidden flag runs worst case and is hidden from -h", func(t *testing.T) {
		wc := makeWorstCases()[0]
		res := runWorstCase(bin, compare.Tool{Name: "redact"}, wc, nil)
		if res.TimedOut || res.Err != "" || res.Name != wc.Name || res.Bytes != len(wc.Text) {
			t.Fatalf("runWorstCase via binary = %+v", res)
		}

		helpOut, _ := exec.Command(bin, "-h").CombinedOutput()
		if strings.Contains(string(helpOut), "internal-worst") {
			t.Errorf("-h leaked internal worst-case flag:\n%s", helpOut)
		}
	})
}

func TestReportSelfMarkedSetNote(t *testing.T) {
	rep := Report{
		Sets: []SetReport{
			{
				Name:             "goredact",
				Selection:        "fixtures",
				Excluded:         3,
				ExcludedByReason: map[string]int{"no secret span confirmed by goredact": 3},
				TextRows:         []TextStats{{Tool: "goredact", Secrets: 10, Hidden: 10}},
			},
			{
				Name:             "portcullis",
				Selection:        "knownTokens",
				Excluded:         0,
				ExcludedByReason: map[string]int{},
				TextRows:         []TextStats{{Tool: "portcullis", Secrets: 10, Hidden: 10}},
			},
		},
	}

	md := renderMarkdown(rep)

	_, afterGoredact, ok := strings.Cut(md, "## Set: goredact\n")
	if !ok {
		t.Fatalf("missing goredact section:\n%s", md)
	}
	goredactSec, afterPortcullis, ok := strings.Cut(afterGoredact, "## Set: portcullis\n")
	if !ok {
		t.Fatalf("missing portcullis section:\n%s", md)
	}

	if !strings.Contains(goredactSec, "3 examples left out") {
		t.Errorf("goredact set section missing count of left-out examples:\n%s", goredactSec)
	}
	if !strings.Contains(afterPortcullis, "0 examples left out") {
		t.Errorf("portcullis set section missing count of left-out examples:\n%s", afterPortcullis)
	}
}

func TestReportSetSourceCommit(t *testing.T) {
	rep := Report{
		Sets: []SetReport{
			{
				Name:         "flare-redact",
				Version:      "v1.15.2",
				SourceCommit: "d910deb",
			},
			{
				Name:    "betterleaks",
				Version: "v2.0.3",
			},
		},
	}

	md := renderMarkdown(rep)
	if !strings.Contains(md, "| flare-redact | `v1.15.2` (src `d910deb`) |") {
		t.Errorf("markdown missing source commit beside version:\n%s", md)
	}
	if !strings.Contains(md, "| betterleaks | `v2.0.3` |") {
		t.Errorf("markdown unexpectedly altered set without source commit:\n%s", md)
	}

	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"sourceCommit":"d910deb"`) {
		t.Errorf("JSON missing sourceCommit field: %s", raw)
	}
}

func TestToolWithoutCheckoutIsSkipped(t *testing.T) {
	tools, skipped, err := setupTools([]string{"redact", "detect-secrets"}, compare.Options{})
	if err != nil || len(tools) != 1 || len(skipped) != 1 || skipped[0].Name != "detect-secrets" {
		t.Fatalf("setupTools = %d tools, skipped %+v, err %v", len(tools), skipped, err)
	}
	md := renderMarkdown(Report{SkippedTools: skipped})
	if !strings.Contains(md, "_Skipped detect-secrets: ") || !strings.Contains(md, "-src detect-secrets=<dir>") {
		t.Errorf("the report does not say why detect-secrets is missing:\n%s", md)
	}
}

func TestReportToolInOwnProcess(t *testing.T) {
	var busy time.Duration
	tool := compare.Tool{
		Name: "other-process",
		Text: func(s string) (string, error) { busy += 10 * time.Millisecond; return s, nil },
		Busy: func() time.Duration { return busy },
	}
	lines := []string{"a", "b"}
	speed := runSpeedBench(tool, lines, lines)
	if speed.NsPerLine != 1e7 {
		t.Errorf("NsPerLine = %v, want the 10 ms that the process reports", speed.NsPerLine)
	}
	md := renderMarkdown(Report{
		Tools: []ToolInfo{{Name: tool.Name, Version: "1.5.0", SourceCommit: "01886c8", OutsideModules: -1}},
		Speed: []SpeedResult{speed},
	})
	for _, want := range []string{"`1.5.0` (src `01886c8`) | not offered | n/a |", "| n/a | n/a |"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
}
