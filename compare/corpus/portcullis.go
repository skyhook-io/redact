package corpus

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"

	"github.com/docker/portcullis"
)

// portcullisExcludedRules lists non-credential rule and test IDs in portcullis
// (payment cards, IBAN, and US SSN).
var portcullisExcludedRules = map[string]bool{
	"visa":           true,
	"mastercard":     true,
	"amex":           true,
	"iban_gb":        true,
	"iban_de":        true,
	"ssn_hyphenated": true,
	"ssn_spaced":     true,
	"TestPIIRedactorsMirrorMemclawValidation":         true,
	"TestPIIRedactorsRejectInvalidChecksumsAndRanges": true,
}

func loadPortcullis(opts Options) (Set, error) {
	const mod = "github.com/docker/portcullis"
	s := Set{
		Name:             "portcullis",
		Source:           "portcullis",
		Module:           mod,
		Version:          modVersion(mod),
		Selection:        "portcullis_test.go knownTokens() (spans via portcullis.Find), harmless/negative tables, and edge_cases_test.go, excluding card/IBAN/SSN PII tests",
		ExcludedByReason: map[string]int{},
	}

	dir, err := ResolveModuleDir(opts, "portcullis", mod)
	if err != nil {
		s.Skipped = true
		s.SkipReason = err.Error()
		return s, nil
	}
	s.SourceDir = dir

	fset := token.NewFileSet()
	seenKeep := map[string]bool{}

	// Parse portcullis_test.go.
	ptFile := filepath.Join(dir, "portcullis_test.go")
	if af, err := parser.ParseFile(fset, ptFile, nil, 0); err == nil {
		fileScope := newScope(nil)
		fileScope.collectDecls(af.Decls)
		for _, decl := range af.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if portcullisExcludedRules[fn.Name.Name] {
				n := countTableRows(fn.Body)
				if n == 0 {
					n = 1
				}
				for range n {
					s.exclude("non-credential rule id (PII)")
				}
				continue
			}
			fnScope := newScope(fileScope)
			fnScope.collectStmts(fn.Body.List, token.NoPos)

			switch fn.Name.Name {
			case "knownTokens":
				importPortcullisKnownTokens(fset, "portcullis_test.go", fnScope, fn.Body, &s)
			case "TestContainsIgnoresHarmlessText",
				"TestRedactPreservesNonMatchingText",
				"TestCaseSensitiveRulesIgnoreLowercaseLookalikes":
				importPortcullisKeepTable(fset, "portcullis_test.go", fn.Name.Name, fnScope, fn.Body, seenKeep, &s)
			case "TestConnectionStringRulesIgnoreTemplatePlaceholders":
				importPortcullisKeepCombinations(fset, "portcullis_test.go", fn.Name.Name, fnScope, fn.Body, seenKeep, &s)
			}
		}
	} else {
		s.Skipped = true
		s.SkipReason = "cannot parse portcullis_test.go: " + err.Error()
		return s, nil
	}

	// Parse edge_cases_test.go.
	ecFile := filepath.Join(dir, "edge_cases_test.go")
	if af, err := parser.ParseFile(fset, ecFile, nil, 0); err == nil {
		fileScope := newScope(nil)
		fileScope.collectDecls(af.Decls)
		for _, decl := range af.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			fnScope := newScope(fileScope)
			fnScope.collectStmts(fn.Body.List, token.NoPos)
			switch fn.Name.Name {
			case "TestNoisyKeywordsFalsePositives":
				importPortcullisKeepTable(fset, "edge_cases_test.go", fn.Name.Name, fnScope, fn.Body, seenKeep, &s)
			case "TestConnectionStringContextPreservation":
				importPortcullisConnPreserve(fset, "edge_cases_test.go", fnScope, fn.Body, &s)
			}
		}
	}

	return s, nil
}

func importPortcullisKnownTokens(fset *token.FileSet, relPath string, sc *scope, body *ast.BlockStmt, s *Set) {
	ast.Inspect(body, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		at, ok := cl.Type.(*ast.ArrayType)
		if !ok || at.Len != nil {
			return true
		}
		id, ok := at.Elt.(*ast.Ident)
		if !ok || id.Name != "knownToken" {
			return true
		}
		for _, elt := range cl.Elts {
			row, ok := elt.(*ast.CompositeLit)
			if !ok {
				s.exclude("non-literal knownToken row")
				continue
			}
			var name, text string
			var okN, okT bool
			if len(row.Elts) == 2 {
				if _, keyed := row.Elts[0].(*ast.KeyValueExpr); !keyed {
					name, okN = sc.evalString(row.Elts[0])
					text, okT = sc.evalString(row.Elts[1])
				} else {
					fields := keyedFields(row)
					name, okN = sc.evalString(fields["name"])
					text, okT = sc.evalString(fields["text"])
				}
			}
			if !okN || !okT {
				s.exclude("unevaluated AST expression")
				continue
			}
			if portcullisExcludedRules[name] {
				s.exclude("non-credential rule id (PII)")
				continue
			}
			matches := portcullis.Find(text)
			spans := make([]Span, 0, len(matches))
			for _, m := range matches {
				spans = append(spans, Span{Start: m.Start, End: m.End})
			}
			spans = mergeSpans(len(text), spans)
			if len(spans) == 0 {
				s.exclude("no secret span confirmed by portcullis")
				continue
			}
			loc := fmt.Sprintf("%s:%d", relPath, fset.Position(row.Pos()).Line)
			s.Text = append(s.Text, Case{
				ID:       name,
				Source:   "portcullis",
				RuleID:   name,
				Location: loc,
				Text:     text,
				Secrets:  spans,
			})
			s.Imported++
		}
		return false
	})
}

func importPortcullisConnPreserve(fset *token.FileSet, relPath string, sc *scope, body *ast.BlockStmt, s *Set) {
	for _, tbl := range findStructTables(body) {
		for _, elt := range tbl.Elts {
			row, ok := elt.(*ast.CompositeLit)
			if !ok {
				continue
			}
			fields := keyedFields(row)
			name, okN := sc.evalString(fields["name"])
			input, okI := sc.evalString(fields["input"])
			secret, okS := sc.evalString(fields["mustNotHave"])
			if !okN || !okI || !okS {
				s.exclude("unevaluated AST expression")
				continue
			}
			spans, ok := locateUnique(input, []string{secret})
			if !ok {
				s.exclude("ambiguous or missing secret span")
				continue
			}
			loc := fmt.Sprintf("%s:%d", relPath, fset.Position(row.Pos()).Line)
			s.Text = append(s.Text, Case{
				ID:       "conn/" + name,
				Source:   "portcullis",
				RuleID:   "connection_string",
				Location: loc,
				Text:     input,
				Secrets:  spans,
			})
			s.Imported++
		}
	}
}

func importPortcullisKeepCombinations(fset *token.FileSet, relPath, funcName string, sc *scope, body *ast.BlockStmt, seen map[string]bool, s *Set) {
	lists := map[string][]string{}
	for _, st := range body.List {
		as, ok := st.(*ast.AssignStmt)
		if !ok || (as.Tok != token.DEFINE && as.Tok != token.ASSIGN) || len(as.Lhs) != len(as.Rhs) {
			continue
		}
		for i, lhs := range as.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || id.Name == "_" {
				continue
			}
			if vals, ok := sc.evalStringSlice(as.Rhs[i]); ok {
				lists[id.Name] = vals
			}
		}
	}

	seq := 0
	var walkRange func(rs *ast.RangeStmt, cur *scope)
	walkRange = func(rs *ast.RangeStmt, cur *scope) {
		var vals []string
		if id, ok := rs.X.(*ast.Ident); ok {
			vals = lists[id.Name]
		} else {
			vals, _ = cur.evalStringSlice(rs.X)
		}
		var varName string
		if id, ok := rs.Value.(*ast.Ident); ok && id.Name != "_" {
			varName = id.Name
		}
		var nested []*ast.RangeStmt
		for _, st := range rs.Body.List {
			if inner, ok := st.(*ast.RangeStmt); ok {
				nested = append(nested, inner)
			}
		}
		for _, v := range vals {
			child := newScope(cur)
			if varName != "" {
				child.strs[varName] = v
			}
			if len(nested) > 0 {
				for _, inner := range nested {
					walkRange(inner, child)
				}
				continue
			}
			child.collectStmts(rs.Body.List, token.NoPos)
			var arg ast.Expr
			var pos token.Pos
			ast.Inspect(rs.Body, func(n ast.Node) bool {
				if arg != nil {
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 1 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Contains" {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "portcullis" {
					arg = call.Args[0]
					pos = call.Pos()
					return false
				}
				return true
			})
			if arg == nil {
				continue
			}
			text, ok := child.evalString(arg)
			if !ok {
				s.exclude("unevaluated AST expression")
				continue
			}
			addPortcullisKeep(fset, relPath, funcName, pos, "", text, &seq, seen, s)
		}
	}

	for _, st := range body.List {
		if rs, ok := st.(*ast.RangeStmt); ok {
			walkRange(rs, sc)
		}
	}
}

func importPortcullisKeepTable(fset *token.FileSet, relPath, funcName string, sc *scope, body *ast.BlockStmt, seen map[string]bool, s *Set) {
	seq := 0
	ast.Inspect(body, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		at, ok := cl.Type.(*ast.ArrayType)
		if !ok || at.Len != nil {
			return true
		}

		// []string{...}
		if id, ok := at.Elt.(*ast.Ident); ok && id.Name == "string" {
			for _, elt := range cl.Elts {
				text, ok := sc.evalString(elt)
				if !ok {
					s.exclude("unevaluated AST expression")
					continue
				}
				addPortcullisKeep(fset, relPath, funcName, elt.Pos(), "", text, &seq, seen, s)
			}
			return false
		}

		// []struct{ name, text string }{...} or similar
		if _, ok := at.Elt.(*ast.StructType); ok {
			for _, elt := range cl.Elts {
				row, ok := elt.(*ast.CompositeLit)
				if !ok {
					continue
				}
				var name, text string
				var okT bool
				if len(row.Elts) >= 2 {
					if _, keyed := row.Elts[0].(*ast.KeyValueExpr); !keyed {
						name, _ = sc.evalString(row.Elts[0])
						text, okT = sc.evalString(row.Elts[1])
					} else {
						fields := keyedFields(row)
						name, _ = sc.evalString(fields["name"])
						if expr, ok := fields["text"]; ok {
							text, okT = sc.evalString(expr)
						} else if expr, ok := fields["input"]; ok {
							text, okT = sc.evalString(expr)
						}
					}
				}
				if !okT {
					s.exclude("unevaluated AST expression")
					continue
				}
				addPortcullisKeep(fset, relPath, funcName, row.Pos(), name, text, &seq, seen, s)
			}
			return false
		}
		return true
	})
}

func addPortcullisKeep(fset *token.FileSet, relPath, funcName string, pos token.Pos, name, text string, seq *int, seen map[string]bool, s *Set) {
	if text == "" {
		s.exclude("empty input")
		return
	}
	if seen[text] {
		s.exclude("duplicate keep input")
		return
	}
	if portcullis.Contains(text) {
		s.exclude("cross-rule negative (flagged by portcullis)")
		return
	}
	seen[text] = true
	*seq++
	id := fmt.Sprintf("keep/%s/%d", funcName, *seq)
	if name != "" {
		id = "keep/" + name
	}
	s.Text = append(s.Text, Case{
		ID:       id,
		Source:   "portcullis",
		RuleID:   "keep",
		Location: fmt.Sprintf("%s:%d", relPath, fset.Position(pos).Line),
		Text:     text,
		Keep:     true,
	})
	s.Imported++
}

func countTableRows(body *ast.BlockStmt) int {
	total := 0
	ast.Inspect(body, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if at, ok := cl.Type.(*ast.ArrayType); ok && at.Len == nil {
			total += len(cl.Elts)
			return false
		}
		return true
	})
	return total
}
