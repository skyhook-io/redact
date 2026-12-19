package corpus

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"

	blredact "github.com/betterleaks/betterleaks/v2/redact"
)

// betterleaksExcludedRules lists non-credential rule IDs in Betterleaks.
// Betterleaks focuses on secrets/credentials; none of its built-in rules
// target email, phone, card, IBAN, or personal names as of v2.0.3, so this map
// documents the explicit filter and stays ready for future additions.
var betterleaksExcludedRules = map[string]bool{
	"email":       true,
	"phone":       true,
	"credit-card": true,
	"iban":        true,
	"ssn":         true,
}

func loadBetterleaks(opts Options) (Set, error) {
	const mod = "github.com/betterleaks/betterleaks/v2"
	s := Set{
		Name:             "betterleaks",
		Source:           "betterleaks",
		Module:           mod,
		Version:          modVersion(mod),
		Selection:        "rules/*.go rulebuilder.Add(config.Rule{Tests: ...}), excluding SkipReport component rules, path-scoped rules, cross-rule negatives, and non-unique secret occurrences",
		ExcludedByReason: map[string]int{},
	}

	dir, err := ResolveModuleDir(opts, "betterleaks", mod)
	if err != nil {
		s.Skipped = true
		s.SkipReason = err.Error()
		return s, nil
	}
	s.SourceDir = dir

	bl, err := blredact.New()
	if err != nil {
		return s, err
	}

	files, err := filepath.Glob(filepath.Join(dir, "rules", "*.go"))
	if err != nil {
		return s, err
	}
	slices.Sort(files)

	fset := token.NewFileSet()
	parsed := make([]*ast.File, 0, len(files))
	fileNames := make([]string, 0, len(files))
	pkgScope := newScope(nil)

	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			s.exclude("parse error")
			continue
		}
		parsed = append(parsed, af)
		fileNames = append(fileNames, f)
		pkgScope.collectDecls(af.Decls)
	}
	// Second pass resolves cross-file constants.
	for _, af := range parsed {
		pkgScope.collectDecls(af.Decls)
	}

	idCounts := map[string]int{}
	for idx, af := range parsed {
		relPath, _ := filepath.Rel(dir, fileNames[idx])
		ast.Inspect(af, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Add" {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "rulebuilder" || len(call.Args) != 1 {
				return true
			}
			ruleLit, ok := call.Args[0].(*ast.CompositeLit)
			if !ok {
				return true
			}
			importBetterleaksRule(fset, relPath, pkgScope, bl, ruleLit, idCounts, &s)
			return false
		})
	}

	return s, nil
}

func importBetterleaksRule(fset *token.FileSet, relPath string, sc *scope, bl *blredact.Redactor, ruleLit *ast.CompositeLit, idCounts map[string]int, s *Set) {
	var ruleID string
	var skipReport bool
	var hasPath bool
	var testsExpr ast.Expr

	for _, elt := range ruleLit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch key.Name {
		case "ID":
			ruleID, _ = sc.evalString(kv.Value)
		case "SkipReport":
			skipReport, _ = sc.evalBool(kv.Value)
		case "Path":
			if v, ok := sc.evalString(kv.Value); ok && v != "" {
				hasPath = true
			}
		case "Tests":
			testsExpr = kv.Value
		}
	}

	if testsExpr == nil {
		return
	}
	testsLit, ok := testsExpr.(*ast.CompositeLit)
	if !ok {
		s.exclude("non-literal Tests expression")
		return
	}

	if betterleaksExcludedRules[ruleID] {
		for range testsLit.Elts {
			s.exclude("non-credential rule id")
		}
		return
	}
	if skipReport {
		for range testsLit.Elts {
			s.exclude("skip-report component rule")
		}
		return
	}
	if hasPath {
		for range testsLit.Elts {
			s.exclude("file-path scoped rule")
		}
		return
	}

	for _, elt := range testsLit.Elts {
		pos := fset.Position(elt.Pos())
		loc := fmt.Sprintf("%s:%d", relPath, pos.Line)
		importBetterleaksTest(ruleID, loc, sc, bl, elt, idCounts, s)
	}
}

func importBetterleaksTest(ruleID, loc string, sc *scope, bl *blredact.Redactor, expr ast.Expr, idCounts map[string]int, s *Set) {
	switch e := expr.(type) {
	case *ast.CallExpr:
		sel, ok := e.Fun.(*ast.SelectorExpr)
		if !ok {
			s.exclude("unsupported test helper call")
			return
		}
		switch sel.Sel.Name {
		case "MatchComponent", "NoMatchComponent":
			s.exclude("component-only test")
			return
		case "Match":
			if len(e.Args) != 3 {
				s.exclude("unexpected Match arity")
				return
			}
			input, okI := sc.evalString(e.Args[1])
			secret, okS := sc.evalString(e.Args[2])
			if !okI || !okS {
				s.exclude("unevaluated AST expression")
				return
			}
			spans, ok := locateUnique(input, []string{secret})
			if !ok {
				s.exclude("ambiguous or missing secret span")
				return
			}
			idCounts[ruleID]++
			s.Text = append(s.Text, Case{
				ID:       fmt.Sprintf("%s/%d", ruleID, idCounts[ruleID]),
				Source:   "betterleaks",
				RuleID:   ruleID,
				Location: loc,
				Text:     input,
				Secrets:  spans,
			})
			s.Imported++
		case "NoMatch":
			if len(e.Args) != 2 {
				s.exclude("unexpected NoMatch arity")
				return
			}
			input, okI := sc.evalString(e.Args[1])
			if !okI {
				s.exclude("unevaluated AST expression")
				return
			}
			if out, err := bl.String(input); err == nil && out != input {
				s.exclude("cross-rule negative (flagged by another betterleaks rule)")
				return
			}
			idCounts[ruleID]++
			s.Text = append(s.Text, Case{
				ID:       fmt.Sprintf("%s/%d", ruleID, idCounts[ruleID]),
				Source:   "betterleaks",
				RuleID:   ruleID,
				Location: loc,
				Text:     input,
				Keep:     true,
			})
			s.Imported++
		default:
			s.exclude("unsupported test helper call")
		}

	case *ast.CompositeLit:
		var input string
		var hasInput bool
		var mode string
		var hasAttrs bool
		var expectExpr ast.Expr
		for _, field := range e.Elts {
			kv, ok := field.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			k, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			switch k.Name {
			case "Input":
				input, hasInput = sc.evalString(kv.Value)
			case "Mode":
				mode, _ = sc.evalString(kv.Value)
			case "Attributes":
				hasAttrs = true
			case "Expect":
				expectExpr = kv.Value
			}
		}
		if mode == "match" {
			s.exclude("component-only test")
			return
		}
		if hasAttrs {
			s.exclude("file-attribute dependent test")
			return
		}
		if !hasInput {
			s.exclude("unevaluated AST expression")
			return
		}
		if expectExpr == nil {
			s.exclude("missing Expect field")
			return
		}
		expectLit, ok := expectExpr.(*ast.CompositeLit)
		if !ok {
			s.exclude("non-literal Expect field")
			return
		}
		if len(expectLit.Elts) == 0 {
			if out, err := bl.String(input); err == nil && out != input {
				s.exclude("cross-rule negative (flagged by another betterleaks rule)")
				return
			}
			idCounts[ruleID]++
			s.Text = append(s.Text, Case{
				ID:       fmt.Sprintf("%s/%d", ruleID, idCounts[ruleID]),
				Source:   "betterleaks",
				RuleID:   ruleID,
				Location: loc,
				Text:     input,
				Keep:     true,
			})
			s.Imported++
			return
		}
		secrets := make([]string, 0, len(expectLit.Elts))
		hasCaptures := false
		for _, expElt := range expectLit.Elts {
			expLit, ok := expElt.(*ast.CompositeLit)
			if !ok {
				s.exclude("non-literal ExpectedFinding")
				return
			}
			var sec string
			var okSec bool
			for _, ef := range expLit.Elts {
				kv, ok := ef.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if k, ok := kv.Key.(*ast.Ident); ok {
					switch k.Name {
					case "Secret":
						sec, okSec = sc.evalString(kv.Value)
					case "Captures":
						hasCaptures = true
					}
				}
			}
			if !okSec {
				s.exclude("unevaluated AST expression")
				return
			}
			secrets = append(secrets, sec)
		}
		spans, ok := locateUnique(input, secrets)
		if !ok {
			s.exclude("ambiguous or missing secret span")
			return
		}
		// In jwt-base64, Expect.Secret records only the small header capture
		// group while Betterleaks' redactor replaces the entire base64 token.
		if ruleID == "jwt-base64" && hasCaptures {
			if out, err := bl.String(input); err == nil {
				if derived := deriveMarkerSpans(input, out, blredact.DefaultReplacement); len(derived) > 0 {
					spans = derived
				}
			}
		}
		idCounts[ruleID]++
		s.Text = append(s.Text, Case{
			ID:       fmt.Sprintf("%s/%d", ruleID, idCounts[ruleID]),
			Source:   "betterleaks",
			RuleID:   ruleID,
			Location: loc,
			Text:     input,
			Secrets:  spans,
		})
		s.Imported++

	default:
		s.exclude("unsupported Tests element")
	}
}
