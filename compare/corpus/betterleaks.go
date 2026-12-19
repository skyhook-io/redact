package corpus

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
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
		Selection:        "rules/ (including rules/generic/) rulebuilder.Add(config.Rule{...}) and same-package helpers returning a rule literal, excluding SkipReport component rules, path-scoped rules, cross-rule negatives, and non-unique secret occurrences",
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

	rulesRoot := filepath.Join(dir, "rules")
	filesByDir := map[string][]string{}
	err = filepath.WalkDir(rulesRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		pkgDir := filepath.Dir(path)
		filesByDir[pkgDir] = append(filesByDir[pkgDir], path)
		return nil
	})
	if err != nil {
		return s, err
	}

	pkgDirs := make([]string, 0, len(filesByDir))
	for pkgDir := range filesByDir {
		pkgDirs = append(pkgDirs, pkgDir)
	}
	slices.Sort(pkgDirs)

	fset := token.NewFileSet()
	idCounts := map[string]int{}

	for _, pkgDir := range pkgDirs {
		files := filesByDir[pkgDir]
		slices.Sort(files)

		parsed := make([]*ast.File, 0, len(files))
		pkgScope := newScope(nil)
		pkgFuncs := map[string]*ast.FuncDecl{}

		for _, f := range files {
			af, err := parser.ParseFile(fset, f, nil, 0)
			if err != nil {
				s.exclude("parse error")
				continue
			}
			parsed = append(parsed, af)
			pkgScope.collectDecls(af.Decls)
			for _, decl := range af.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Body != nil {
					pkgFuncs[fn.Name.Name] = fn
				}
			}
		}
		// Second pass resolves cross-file constants.
		for _, af := range parsed {
			pkgScope.collectDecls(af.Decls)
		}

		for _, af := range parsed {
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
				if !ok || pkg.Name != "rulebuilder" {
					return true
				}
				if len(call.Args) != 1 {
					s.exclude("unexpected rulebuilder.Add arity")
					return false
				}
				resolved, reason := resolveBetterleaksRule(call.Args[0], pkgScope, pkgFuncs)
				if reason != "" {
					s.exclude(reason)
					return false
				}
				importBetterleaksRule(fset, dir, resolved, bl, idCounts, &s)
				return false
			})
		}
	}

	return s, nil
}

type resolvedBetterleaksRule struct {
	lit        *ast.CompositeLit
	extra      map[string]ast.Expr
	sc         *scope
	testParams map[string][]ast.Expr
}

func resolveBetterleaksRule(arg ast.Expr, pkgScope *scope, pkgFuncs map[string]*ast.FuncDecl) (resolvedBetterleaksRule, string) {
	for {
		p, ok := arg.(*ast.ParenExpr)
		if !ok {
			break
		}
		arg = p.X
	}
	switch e := arg.(type) {
	case *ast.CompositeLit:
		return resolvedBetterleaksRule{lit: e, sc: pkgScope}, ""
	case *ast.CallExpr:
		fnIdent, ok := e.Fun.(*ast.Ident)
		if !ok {
			return resolvedBetterleaksRule{}, "unresolved rule helper call"
		}
		fn, ok := pkgFuncs[fnIdent.Name]
		if !ok || fn.Body == nil {
			return resolvedBetterleaksRule{}, "unresolved rule helper call"
		}
		return evalBetterleaksRuleHelper(fn, e, pkgScope)
	default:
		return resolvedBetterleaksRule{}, "non-literal rulebuilder.Add argument"
	}
}

func evalBetterleaksRuleHelper(fn *ast.FuncDecl, call *ast.CallExpr, pkgScope *scope) (resolvedBetterleaksRule, string) {
	fnScope := newScope(pkgScope)
	testParams := map[string][]ast.Expr{}

	if fn.Type.Params != nil {
		argIdx := 0
		for _, field := range fn.Type.Params.List {
			if len(field.Names) == 0 {
				argIdx++
				continue
			}
			if _, variadic := field.Type.(*ast.Ellipsis); variadic {
				name := field.Names[0].Name
				if argIdx <= len(call.Args) {
					if call.Ellipsis.IsValid() {
						if argIdx < len(call.Args) {
							if cl, ok := call.Args[argIdx].(*ast.CompositeLit); ok {
								testParams[name] = cl.Elts
							}
						}
					} else {
						testParams[name] = call.Args[argIdx:]
					}
				}
				break
			}
			for _, pn := range field.Names {
				if argIdx < len(call.Args) {
					val := call.Args[argIdx]
					if v, ok := pkgScope.evalString(val); ok {
						fnScope.strs[pn.Name] = v
					} else if n, ok := pkgScope.evalInt(val); ok {
						fnScope.ints[pn.Name] = n
					} else if b, ok := pkgScope.evalBool(val); ok {
						fnScope.bools[pn.Name] = b
					} else if cl, ok := val.(*ast.CompositeLit); ok {
						testParams[pn.Name] = cl.Elts
					}
				}
				argIdx++
			}
		}
	}

	if countDirectReturns(fn.Body.List) != 1 {
		return resolvedBetterleaksRule{}, "helper did not return a single rule literal"
	}

	localRules := map[string]*ast.CompositeLit{}
	localExtras := map[string]map[string]ast.Expr{}
	var retExpr ast.Expr

	for _, st := range fn.Body.List {
		fnScope.collectStmts([]ast.Stmt{st}, token.NoPos)
		switch x := st.(type) {
		case *ast.DeclStmt:
			gd, ok := x.Decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, ident := range vs.Names {
					if i >= len(vs.Values) || ident.Name == "_" {
						continue
					}
					if cl, ok := vs.Values[i].(*ast.CompositeLit); ok {
						localRules[ident.Name] = cl
						localExtras[ident.Name] = map[string]ast.Expr{}
					}
				}
			}
		case *ast.AssignStmt:
			if (x.Tok != token.DEFINE && x.Tok != token.ASSIGN) || len(x.Lhs) != 1 || len(x.Rhs) != 1 {
				continue
			}
			switch lhs := x.Lhs[0].(type) {
			case *ast.Ident:
				if cl, ok := x.Rhs[0].(*ast.CompositeLit); ok {
					localRules[lhs.Name] = cl
					localExtras[lhs.Name] = map[string]ast.Expr{}
				} else if id, ok := x.Rhs[0].(*ast.Ident); ok {
					if cl, ok := localRules[id.Name]; ok {
						localRules[lhs.Name] = cl
						localExtras[lhs.Name] = maps.Clone(localExtras[id.Name])
					}
				}
			case *ast.SelectorExpr:
				if base, ok := lhs.X.(*ast.Ident); ok {
					if ex, ok := localExtras[base.Name]; ok {
						ex[lhs.Sel.Name] = x.Rhs[0]
					}
				}
			}
		case *ast.ReturnStmt:
			if len(x.Results) == 1 {
				retExpr = x.Results[0]
			}
		}
	}

	if retExpr == nil {
		return resolvedBetterleaksRule{}, "helper did not return a single rule literal"
	}
	for {
		p, ok := retExpr.(*ast.ParenExpr)
		if !ok {
			break
		}
		retExpr = p.X
	}
	switch r := retExpr.(type) {
	case *ast.CompositeLit:
		return resolvedBetterleaksRule{lit: r, sc: fnScope, testParams: testParams}, ""
	case *ast.Ident:
		if cl, ok := localRules[r.Name]; ok {
			return resolvedBetterleaksRule{lit: cl, extra: localExtras[r.Name], sc: fnScope, testParams: testParams}, ""
		}
	}
	return resolvedBetterleaksRule{}, "helper did not return a single rule literal"
}

// countDirectReturns counts return statements belonging to the function itself,
// ignoring returns inside nested function literals.
func countDirectReturns(stmts []ast.Stmt) int {
	n := 0
	for _, st := range stmts {
		ast.Inspect(st, func(node ast.Node) bool {
			if _, ok := node.(*ast.FuncLit); ok {
				return false
			}
			if _, ok := node.(*ast.ReturnStmt); ok {
				n++
			}
			return true
		})
	}
	return n
}

func importBetterleaksRule(fset *token.FileSet, rootDir string, resolved resolvedBetterleaksRule, bl *blredact.Redactor, idCounts map[string]int, s *Set) {
	var ruleID string
	var skipReport bool
	var hasPath bool
	var testsExpr ast.Expr

	sc := resolved.sc
	applyField := func(name string, val ast.Expr) {
		switch name {
		case "ID":
			ruleID, _ = sc.evalString(val)
		case "SkipReport":
			skipReport, _ = sc.evalBool(val)
		case "Path":
			if v, ok := sc.evalString(val); ok && v != "" {
				hasPath = true
			}
		case "Tests":
			testsExpr = val
		}
	}

	for _, elt := range resolved.lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		applyField(key.Name, kv.Value)
	}
	for _, name := range []string{"ID", "SkipReport", "Path", "Tests"} {
		if val, ok := resolved.extra[name]; ok {
			applyField(name, val)
		}
	}

	if testsExpr == nil {
		s.exclude("rule has no Tests field")
		return
	}
	var testElts []ast.Expr
	switch te := testsExpr.(type) {
	case *ast.CompositeLit:
		testElts = te.Elts
	case *ast.Ident:
		elts, ok := resolved.testParams[te.Name]
		if !ok {
			s.exclude("non-literal Tests expression")
			return
		}
		testElts = elts
	default:
		s.exclude("non-literal Tests expression")
		return
	}

	if betterleaksExcludedRules[ruleID] {
		for range testElts {
			s.exclude("non-credential rule id")
		}
		return
	}
	if skipReport {
		for range testElts {
			s.exclude("skip-report component rule")
		}
		return
	}
	if hasPath {
		for range testElts {
			s.exclude("file-path scoped rule")
		}
		return
	}

	for _, elt := range testElts {
		pos := fset.Position(elt.Pos())
		relPath, err := filepath.Rel(rootDir, pos.Filename)
		if err != nil {
			relPath = pos.Filename
		}
		loc := fmt.Sprintf("%s:%d", filepath.ToSlash(relPath), pos.Line)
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
