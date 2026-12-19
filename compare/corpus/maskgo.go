package corpus

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	mask "github.com/koki-develop/mask-go"
)

// maskgoExcludedRules lists non-credential built-in pattern names in mask-go.
// All 87 built-ins in mask-go v0.7.0 target credentials/tokens; this map
// documents the explicit filter for personal-data categories.
var maskgoExcludedRules = map[string]bool{
	"email":       true,
	"phone":       true,
	"credit_card": true,
	"iban":        true,
	"ssn":         true,
}

func loadMaskGo(opts Options) (Set, error) {
	const mod = "github.com/koki-develop/mask-go"
	s := Set{
		Name:             "mask-go",
		Source:           "mask-go",
		Module:           mod,
		Version:          modVersion(mod),
		Selection:        "builtin_*_test.go Test_<Name> (exact []Span), Test_<Name>_inContext (*-masked spans), and Test_<Name>_noMatch (excluding cross-rule negatives)",
		ExcludedByReason: map[string]int{},
	}

	dir, err := ResolveModuleDir(opts, "mask-go", mod)
	if err != nil {
		s.Skipped = true
		s.SkipReason = err.Error()
		return s, nil
	}
	s.SourceDir = dir

	files, err := filepath.Glob(filepath.Join(dir, "builtin_*_test.go"))
	if err != nil {
		return s, err
	}
	if len(files) == 0 {
		s.Skipped = true
		s.SkipReason = "no builtin_*_test.go files found under " + dir
		return s, nil
	}
	slices.Sort(files)

	masker := mask.New(mask.WithPatterns(mask.AllBuiltinPatterns()...))
	fset := token.NewFileSet()

	for _, f := range files {
		base := filepath.Base(f)
		ruleID := strings.TrimSuffix(strings.TrimPrefix(base, "builtin_"), "_test.go")
		relPath, _ := filepath.Rel(dir, f)

		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			s.exclude("parse error")
			continue
		}
		fileScope := newScope(nil)
		fileScope.collectDecls(af.Decls)

		if maskgoExcludedRules[ruleID] {
			s.exclude("non-credential rule id")
			continue
		}

		seq := 0
		seen := map[string]bool{}
		for _, decl := range af.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Test_") {
				continue
			}
			kind := classifyMaskGoTestFunc(fn.Name.Name)
			if kind == "" {
				continue
			}

			fnScope := newScope(fileScope)
			fnScope.collectStmts(fn.Body.List, token.NoPos)

			tables := findStructTables(fn.Body)
			for _, tbl := range tables {
				for _, elt := range tbl.Elts {
					row, ok := elt.(*ast.CompositeLit)
					if !ok {
						s.exclude("non-literal test row")
						continue
					}
					loc := fmt.Sprintf("%s:%d", relPath, fset.Position(row.Pos()).Line)
					fields := keyedFields(row)

					srcExpr, hasSrc := fields["src"]
					if !hasSrc {
						continue
					}
					src, ok := fnScope.evalString(srcExpr)
					if !ok {
						s.exclude("unevaluated AST expression")
						continue
					}
					if src == "" {
						s.exclude("empty input")
						continue
					}

					switch kind {
					case "primary":
						wantExpr, hasWant := fields["want"]
						if !hasWant {
							s.exclude("missing want field")
							continue
						}
						spans, ok := fnScope.evalSpans(wantExpr)
						if !ok {
							// Some primary tests use want string instead of []Span.
							if wantStr, okS := fnScope.evalString(wantExpr); okS {
								spans, ok = spansFromStarMask(src, wantStr)
							}
						}
						if !ok {
							s.exclude("unevaluated want spans")
							continue
						}
						spans = mergeSpans(len(src), spans)
						if len(spans) == 0 {
							s.exclude("empty spans in positive test")
							continue
						}
						dedupKey := "P:" + src
						if seen[dedupKey] {
							s.exclude("duplicate input in rule")
							continue
						}
						seen[dedupKey] = true
						seq++
						s.Text = append(s.Text, Case{
							ID:       fmt.Sprintf("%s/%d", ruleID, seq),
							Source:   "mask-go",
							RuleID:   ruleID,
							Location: loc,
							Text:     src,
							Secrets:  spans,
						})
						s.Imported++

					case "inContext":
						wantExpr, hasWant := fields["want"]
						if !hasWant {
							s.exclude("missing want field")
							continue
						}
						wantStr, ok := fnScope.evalString(wantExpr)
						if !ok {
							s.exclude("unevaluated AST expression")
							continue
						}
						if wantStr == src {
							if masker.Mask(src) != src {
								s.exclude("cross-rule negative (flagged by another mask-go pattern)")
								continue
							}
							dedupKey := "K:" + src
							if seen[dedupKey] {
								s.exclude("duplicate input in rule")
								continue
							}
							seen[dedupKey] = true
							seq++
							s.Text = append(s.Text, Case{
								ID:       fmt.Sprintf("%s/%d", ruleID, seq),
								Source:   "mask-go",
								RuleID:   ruleID,
								Location: loc,
								Text:     src,
								Keep:     true,
							})
							s.Imported++
							continue
						}
						spans, ok := spansFromStarMask(src, wantStr)
						if !ok || len(spans) == 0 {
							s.exclude("cannot align masked want string")
							continue
						}
						dedupKey := "P:" + src
						if seen[dedupKey] {
							s.exclude("duplicate input in rule")
							continue
						}
						seen[dedupKey] = true
						seq++
						s.Text = append(s.Text, Case{
							ID:       fmt.Sprintf("%s/%d", ruleID, seq),
							Source:   "mask-go",
							RuleID:   ruleID,
							Location: loc,
							Text:     src,
							Secrets:  spans,
						})
						s.Imported++

					case "noMatch":
						if masker.Mask(src) != src {
							s.exclude("cross-rule negative (flagged by another mask-go pattern)")
							continue
						}
						dedupKey := "K:" + src
						if seen[dedupKey] {
							s.exclude("duplicate input in rule")
							continue
						}
						seen[dedupKey] = true
						seq++
						s.Text = append(s.Text, Case{
							ID:       fmt.Sprintf("%s/%d", ruleID, seq),
							Source:   "mask-go",
							RuleID:   ruleID,
							Location: loc,
							Text:     src,
							Keep:     true,
						})
						s.Imported++
					}
				}
			}
		}
	}

	return s, nil
}

// classifyMaskGoTestFunc selects the three canonical table tests per built-in
// pattern: Test_<Pattern>, Test_<Pattern>_inContext, and Test_<Pattern>_noMatch.
func classifyMaskGoTestFunc(name string) string {
	rest := strings.TrimPrefix(name, "Test_")
	if rest == "" || rest[0] < 'A' || rest[0] > 'Z' {
		// Lowercase Test_* functions are internal helper unit tests.
		return ""
	}
	if !strings.Contains(rest, "_") {
		return "primary"
	}
	if strings.HasSuffix(rest, "_inContext") {
		return "inContext"
	}
	if strings.HasSuffix(rest, "_noMatch") {
		return "noMatch"
	}
	return ""
}

// findStructTables returns slice-of-struct composite literals assigned to `tests`
// or `cases` in body.
func findStructTables(body *ast.BlockStmt) []*ast.CompositeLit {
	var out []*ast.CompositeLit
	ast.Inspect(body, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		at, ok := cl.Type.(*ast.ArrayType)
		if !ok || at.Len != nil {
			return true
		}
		if _, ok := at.Elt.(*ast.StructType); ok {
			out = append(out, cl)
			return false
		}
		return true
	})
	return out
}

func keyedFields(cl *ast.CompositeLit) map[string]ast.Expr {
	out := make(map[string]ast.Expr, len(cl.Elts))
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.Ident); ok {
			out[k.Name] = kv.Value
		}
	}
	return out
}

// spansFromStarMask recovers byte spans in src where mask-go replaced each
// masked rune one-for-one with '*'. It decodes src with utf8.DecodeRuneInString
// so invalid UTF-8 bytes advance by 1 byte rather than utf8.RuneLen(RuneError).
func spansFromStarMask(src, want string) ([]Span, bool) {
	var spans []Span
	si, wi := 0, 0
	inSpan := false
	spanStart := 0
	for si < len(src) && wi < len(want) {
		sr, sSize := utf8.DecodeRuneInString(src[si:])
		wr, wSize := utf8.DecodeRuneInString(want[wi:])
		masked := wr == '*' && sr != '*'
		if !masked && (wr != sr || sSize != wSize || src[si:si+sSize] != want[wi:wi+wSize]) {
			return nil, false
		}
		if masked && !inSpan {
			inSpan = true
			spanStart = si
		} else if !masked && inSpan {
			spans = append(spans, Span{Start: spanStart, End: si})
			inSpan = false
		}
		si += sSize
		wi += wSize
	}
	if si != len(src) || wi != len(want) {
		return nil, false
	}
	if inSpan {
		spans = append(spans, Span{Start: spanStart, End: si})
	}
	return spans, true
}
