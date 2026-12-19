package corpus

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	piishield "github.com/pii-shield/pii-shield/v3/pkg/scanner"
)

// piishieldExcludedFiles are the tests of detectors for personal data.
var piishieldExcludedFiles = map[string]bool{
	"dob_test.go":         true,
	"email_shape_test.go": true,
	"idnumber_test.go":    true,
	"luhn_bin_test.go":    true,
	"luhn_window_test.go": true,
	"phone_test.go":       true,
}

// piishieldPersonalLabels are the types that PII-Shield gives to personal data.
var piishieldPersonalLabels = map[string]bool{
	"card":      true,
	"dob":       true,
	"email":     true,
	"id-number": true,
	"phone":     true,
}

// piishieldMarker matches a marker with or without a type and a hash.
var piishieldMarker = regexp.MustCompile(`\[HIDDEN(?::([^\]:]*))?(?::[^\]]*)?\]`)

const piishieldOtherSettings = "result differs with the default settings"

type piishieldImporter struct {
	set     Set
	scanner *piishield.Scanner // defaults, with the type in the marker
	seen    map[string]bool
	count   map[string]int // cases per rule, for the IDs
}

func loadPIIShield(opts Options) (Set, error) {
	const mod = "github.com/pii-shield/pii-shield/v3"
	cfg := piishield.DefaultConfig()
	cfg.Salt = []byte("the same in every run")
	cfg.EntityTypeLabels = true
	im := piishieldImporter{
		set: Set{
			Name:    "pii-shield",
			Source:  "pii-shield",
			Module:  mod,
			Version: modVersion(mod),
			Selection: "pkg/scanner/*_test.go loops over a table of lines that check that a value is gone, that the line is unchanged, or the whole output; " +
				"sdks/parity/cases.json with default settings (both as far as PII-Shield with default settings agrees)",
			ExcludedByReason: map[string]int{},
		},
		scanner: piishield.NewScanner(cfg),
		seen:    map[string]bool{},
		count:   map[string]int{},
	}
	s := &im.set

	dir, err := ResolveModuleDir(opts, "pii-shield", mod)
	if err != nil {
		s.Skipped, s.SkipReason = true, err.Error()
		return *s, nil
	}
	s.SourceDir = dir
	if err := im.goTests(dir); err != nil {
		return *s, err
	}
	if err := im.parityCases(dir); err != nil {
		return *s, err
	}
	return *s, im.entropyTokens(dir)
}

// parityCases imports the lines with their whole output that all of PII-Shield's
// SDKs are tested with.
func (im *piishieldImporter) parityCases(dir string) error {
	rel := filepath.Join("sdks", "parity", "cases.json")
	raw, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		return err
	}
	var cases []struct {
		Name            string
		Config          map[string]any
		Input, Expected string
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		return fmt.Errorf("parse %s: %w", rel, err)
	}
	for _, c := range cases {
		delete(c.Config, "salt")
		delete(c.Config, "entity_type_labels")
		if len(c.Config) > 0 {
			im.set.exclude("needs other settings")
			continue
		}
		im.addOutput("parity", rel+"#"+c.Name, c.Input, c.Expected)
	}
	return nil
}

// entropyTokens counts the list that the entropy threshold was chosen with:
// generated tokens that are to be hidden for their looks alone. README.md says
// what becomes of them.
func (im *piishieldImporter) entropyTokens(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "pkg", "scanner", "testdata", "f6-corpus.tsv"))
	if err != nil {
		return err
	}
	for line := range strings.Lines(string(raw)) {
		if !strings.HasPrefix(line, "#") {
			im.set.exclude("generated token of the entropy threshold list")
		}
	}
	return nil
}

func (im *piishieldImporter) goTests(dir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "pkg", "scanner", "*_test.go"))
	if err != nil {
		return err
	}
	slices.Sort(files)
	fset := token.NewFileSet()
	pkgScope := newScope(nil)
	parsed := make([]*ast.File, len(files))
	for i, f := range files {
		if parsed[i], err = parser.ParseFile(fset, f, nil, 0); err != nil {
			return err
		}
		pkgScope.collectDecls(parsed[i].Decls)
	}
	for i, af := range parsed {
		t := piishieldTest{im: im, fset: fset, file: filepath.Base(files[i]), tables: map[string]*ast.CompositeLit{}}
		for _, decl := range af.Decls {
			collectTables(decl, t.tables)
		}
		for _, decl := range af.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil && strings.HasPrefix(fn.Name.Name, "Test") {
				t.function(fn, pkgScope)
			}
		}
	}
	return nil
}

// collectTables records the composite literals that a name stands for.
func collectTables(n ast.Node, tables map[string]*ast.CompositeLit) {
	ast.Inspect(n, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ValueSpec:
			for i, name := range x.Names {
				if i < len(x.Values) {
					if cl, ok := x.Values[i].(*ast.CompositeLit); ok {
						tables[name.Name] = cl
					}
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				name, ok := lhs.(*ast.Ident)
				if ok && len(x.Lhs) == len(x.Rhs) {
					if cl, ok := x.Rhs[i].(*ast.CompositeLit); ok {
						tables[name.Name] = cl
					}
				}
			}
		}
		return true
	})
}

// piishieldTest reads the tests of one file.
type piishieldTest struct {
	im     *piishieldImporter
	fset   *token.FileSet
	file   string
	tables map[string]*ast.CompositeLit
}

func (t *piishieldTest) function(fn *ast.FuncDecl, pkgScope *scope) {
	if scanCall(fn.Body) == nil {
		return // a test of something else
	}
	collectTables(fn.Body, t.tables) // the names in this function come first
	fnScope := newScope(pkgScope)
	fnScope.collectStmts(fn.Body.List, token.NoPos)
	found := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		loop, ok := n.(*ast.RangeStmt)
		if !ok || scanCall(loop.Body) == nil || hasInnerScanLoop(loop.Body) {
			return true
		}
		if table := t.table(loop.X); table != nil {
			found = true
			t.loop(loop, table, fnScope)
		}
		return false
	})
	if !found {
		t.im.set.exclude("test without a table of lines")
	}
}

func (t *piishieldTest) table(x ast.Expr) *ast.CompositeLit {
	switch x := x.(type) {
	case *ast.CompositeLit:
		return x
	case *ast.Ident:
		return t.tables[x.Name]
	}
	return nil
}

func (t *piishieldTest) loop(loop *ast.RangeStmt, table *ast.CompositeLit, parent *scope) {
	check := readPIIShieldCheck(loop.Body)
	for _, row := range table.Elts {
		if piishieldExcludedFiles[t.file] {
			t.im.set.exclude("test of a detector for personal data")
			continue
		}
		rowScope := newScope(parent)
		if !bindRow(rowScope, loop, table, row) {
			t.im.set.exclude("unevaluated AST expression")
			continue
		}
		rowScope.collectStmts(loop.Body.List, token.NoPos)
		loc := fmt.Sprintf("pkg/scanner/%s:%d", t.file, t.fset.Position(row.Pos()).Line)
		check.apply(t.im, rowScope, strings.TrimSuffix(t.file, "_test.go"), loc)
	}
}

// bindRow binds the loop variables to one row: to the line itself, to key and
// value, or to each field as "row.field".
func bindRow(s *scope, loop *ast.RangeStmt, table *ast.CompositeLit, row ast.Expr) bool {
	key, _ := loop.Key.(*ast.Ident)
	value, _ := loop.Value.(*ast.Ident)
	if kv, ok := row.(*ast.KeyValueExpr); ok && key != nil {
		k, okK := s.evalString(kv.Key)
		s.strs[key.Name] = k
		if v, ok := s.evalString(kv.Value); ok && value != nil {
			s.strs[value.Name] = v
		}
		return okK
	}
	if value == nil {
		return false
	}
	list, ok := table.Type.(*ast.ArrayType)
	if !ok {
		return false
	}
	st, ok := list.Elt.(*ast.StructType)
	if !ok {
		v, ok := s.evalString(row)
		s.strs[value.Name] = v
		return ok
	}
	fields, ok := row.(*ast.CompositeLit)
	if !ok {
		return false
	}
	for name, expr := range structFields(st, fields) {
		if v, ok := s.evalString(expr); ok {
			s.strs[value.Name+"."+name] = v
		}
	}
	return true
}

func structFields(st *ast.StructType, row *ast.CompositeLit) map[string]ast.Expr {
	if fields := keyedFields(row); len(fields) > 0 {
		return fields
	}
	out := map[string]ast.Expr{}
	i := 0
	for _, f := range st.Fields.List {
		for _, name := range f.Names {
			if i < len(row.Elts) {
				out[name.Name] = row.Elts[i]
			}
			i++
		}
	}
	return out
}

// piishieldCheck is what the body of a loop checks for each row.
type piishieldCheck struct {
	input     ast.Expr   // the line
	marked    ast.Expr   // a line with [[...]] around what has to be hidden, instead of input
	gone      []ast.Expr // must not be in the output
	outputs   []ast.Expr // compared with the whole output
	unchanged bool
	gap       bool // the test records a known gap
}

func readPIIShieldCheck(body *ast.BlockStmt) piishieldCheck {
	var c piishieldCheck
	c.input = scanCall(body).Args[0]
	input := types.ExprString(c.input)
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			c.gap = c.gap || strings.Contains(x.Value, "known limit")
		case *ast.UnaryExpr:
			return x.Op != token.NOT // what has to be there
		case *ast.CallExpr:
			name := callName(x)
			if name == "markedShape" {
				c.marked = x.Args[0]
			}
			if name == "Contains" && len(x.Args) == 2 && isScanOutput(x.Args[0]) {
				c.gone = append(c.gone, x.Args[1])
			}
		case *ast.BinaryExpr:
			if x.Op != token.NEQ {
				return true
			}
			want := x.Y
			if isScanOutput(want) {
				want = x.X
			} else if !isScanOutput(x.X) {
				return true
			}
			if types.ExprString(want) == input {
				c.unchanged = true
			} else {
				c.outputs = append(c.outputs, want)
			}
		}
		return true
	})
	return c
}

func (c piishieldCheck) apply(im *piishieldImporter, s *scope, rule, loc string) {
	if c.gap {
		im.set.exclude("test that records a known gap of PII-Shield")
		return
	}
	if c.marked != nil {
		if line, ok := s.evalString(c.marked); ok {
			im.addMarked(rule, loc, line)
			return
		}
	}
	in, ok := s.evalString(c.input)
	if !ok {
		im.set.exclude("unevaluated AST expression")
		return
	}
	for _, expr := range c.outputs {
		if want, ok := s.evalString(expr); ok && (want == in || strings.Contains(want, "[HIDDEN")) {
			im.addOutput(rule, loc, in, want)
			return
		}
	}
	var secrets []string
	for _, expr := range c.gone {
		v, ok := s.evalString(expr)
		// Some checks take the = or the quotes around a short value along.
		v = strings.TrimRight(strings.TrimLeft(v, `="'\`), `"'\`)
		if ok && v != "" && strings.Contains(in, v) && !slices.Contains(secrets, v) {
			secrets = append(secrets, v)
		}
	}
	switch {
	case len(secrets) > 0:
		im.addSecrets(rule, loc, in, secrets)
	case c.unchanged:
		im.add(rule, loc, in, nil)
	default:
		im.set.exclude("check that names no value")
	}
}

func (im *piishieldImporter) addSecrets(rule, loc, in string, secrets []string) {
	spans, ok := locateUnique(in, secrets)
	if !ok {
		im.set.exclude("secret occurs more than once, or overlaps with another")
		return
	}
	for _, sp := range spans {
		if isWordByte(in, sp.Start-1) && isWordByte(in, sp.Start) || isWordByte(in, sp.End-1) && isWordByte(in, sp.End) {
			im.set.exclude("check names only a piece of the value")
			return
		}
	}
	im.add(rule, loc, in, spans)
}

func (im *piishieldImporter) addOutput(rule, loc, in, want string) {
	spans, _, ok := alignPIIShieldMarkers(in, want)
	if !ok {
		im.set.exclude("cannot align the expected output")
		return
	}
	im.add(rule, loc, in, spans)
}

func (im *piishieldImporter) addMarked(rule, loc, line string) {
	var in strings.Builder
	var spans []Span
	for {
		before, rest, ok := strings.Cut(line, "[[")
		in.WriteString(before)
		if !ok {
			break
		}
		secret, after, _ := strings.Cut(rest, "]]")
		spans = append(spans, Span{Start: in.Len(), End: in.Len() + len(secret)})
		in.WriteString(secret)
		line = after
	}
	im.add(rule, loc, in.String(), spans)
}

// add takes a line with its secrets, or a harmless one without, if PII-Shield
// agrees with its default settings: many of its tests change them.
func (im *piishieldImporter) add(rule, loc, in string, secrets []Span) {
	if in == "" || im.seen[in] {
		im.set.exclude("empty or duplicate input")
		return
	}
	if strings.Contains(in, "[HIDDEN") {
		im.set.exclude("input that PII-Shield already changed")
		return
	}
	im.seen[in] = true
	out := im.scanner.ScanAndRedactText(in)
	if len(secrets) == 0 && out != in {
		im.set.exclude(piishieldOtherSettings)
		return
	}
	hidden, labels, aligned := alignPIIShieldMarkers(in, out)
	for _, sec := range secrets {
		if strings.Contains(piishieldMarker.ReplaceAllString(out, "\x00"), in[sec.Start:sec.End]) {
			im.set.exclude(piishieldOtherSettings)
			return
		}
		for i, h := range hidden {
			if aligned && h.Start < sec.End && sec.Start < h.End && piishieldPersonalLabels[labels[i]] {
				im.set.exclude("personal data (" + labels[i] + ")")
				return
			}
		}
	}
	im.count[rule]++
	im.set.Text = append(im.set.Text, Case{
		ID:       fmt.Sprintf("%s/%d", rule, im.count[rule]),
		Source:   "pii-shield",
		RuleID:   rule,
		Location: loc,
		Text:     in,
		Secrets:  secrets,
		Keep:     len(secrets) == 0,
	})
	im.set.Imported++
}

// alignPIIShieldMarkers finds what the markers in out stand for in in, with the
// type that each of them names. A number gets quotes around its marker in JSON.
func alignPIIShieldMarkers(in, out string) (spans []Span, labels []string, ok bool) {
	var re strings.Builder
	re.WriteString(`^`)
	pos := 0
	for _, m := range piishieldMarker.FindAllStringSubmatchIndex(out, -1) {
		before := out[pos:m[0]]
		pos = m[1]
		if quoted := strings.HasSuffix(before, `"`) && strings.HasPrefix(out[pos:], `"`); quoted {
			re.WriteString(regexp.QuoteMeta(before[:len(before)-1]) + `"?([\s\S]+?)"?`)
			pos++
		} else {
			re.WriteString(regexp.QuoteMeta(before) + `([\s\S]+?)`)
		}
		label := ""
		if m[2] >= 0 {
			label = out[m[2]:m[3]]
		}
		labels = append(labels, label)
	}
	re.WriteString(regexp.QuoteMeta(out[pos:]) + `$`)
	compiled, err := regexp.Compile(re.String())
	if err != nil {
		return nil, nil, false
	}
	m := compiled.FindStringSubmatchIndex(in)
	if m == nil {
		return nil, nil, false
	}
	for i := 2; i < len(m); i += 2 {
		spans = append(spans, Span{Start: m[i], End: m[i+1]})
	}
	return spans, labels, true
}

// scanCall returns the first call of PII-Shield in n.
func scanCall(n ast.Node) *ast.CallExpr {
	var found *ast.CallExpr
	ast.Inspect(n, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && found == nil && len(call.Args) == 1 &&
			(callName(call) == "ScanAndRedact" || callName(call) == "ScanAndRedactText") {
			found = call
		}
		return found == nil
	})
	return found
}

func hasInnerScanLoop(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if loop, ok := n.(*ast.RangeStmt); ok && scanCall(loop.Body) != nil {
			found = true
		}
		return !found
	})
	return found
}

func callName(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// isScanOutput reports whether expr is the output of PII-Shield, by the names
// that its tests give it.
func isScanOutput(expr ast.Expr) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name == "out" || x.Name == "got" || x.Name == "redacted"
	case *ast.CallExpr:
		return callName(x) == "withoutMarkers" || scanCall(x) != nil
	}
	return false
}

func isWordByte(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
