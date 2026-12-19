package corpus

import (
	"encoding/base64"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"strconv"
	"strings"
)

// scope evaluates Go AST expressions from imported source files without
// executing untrusted code. It handles literals, const/var bindings,
// concatenation, strings.Repeat/ToUpper/ToLower/Join, base64 encoding,
// fmt.Sprintf, and len().
type scope struct {
	parent *scope
	strs   map[string]string
	ints   map[string]int
	bools  map[string]bool
}

func newScope(parent *scope) *scope {
	return &scope{
		parent: parent,
		strs:   map[string]string{},
		ints:   map[string]int{},
		bools:  map[string]bool{},
	}
}

func (s *scope) lookupStr(name string) (string, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if v, ok := cur.strs[name]; ok {
			return v, true
		}
	}
	return "", false
}

func (s *scope) lookupInt(name string) (int, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if v, ok := cur.ints[name]; ok {
			return v, true
		}
	}
	return 0, false
}

func (s *scope) lookupBool(name string) (bool, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if v, ok := cur.bools[name]; ok {
			return v, true
		}
	}
	return false, false
}

// collectDecls walks top-level or statement-level const/var declarations and
// records any values that evaluate statically. Multiple passes resolve
// constants that reference earlier or later declarations in the same file.
func (s *scope) collectDecls(decls []ast.Decl) {
	for range 3 {
		changed := false
		for _, d := range decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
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
					if v, ok := s.evalString(vs.Values[i]); ok {
						if prev, exists := s.strs[ident.Name]; !exists || prev != v {
							s.strs[ident.Name] = v
							changed = true
						}
					} else if n, ok := s.evalInt(vs.Values[i]); ok {
						if prev, exists := s.ints[ident.Name]; !exists || prev != n {
							s.ints[ident.Name] = n
							changed = true
						}
					} else if b, ok := s.evalBool(vs.Values[i]); ok {
						if prev, exists := s.bools[ident.Name]; !exists || prev != b {
							s.bools[ident.Name] = b
							changed = true
						}
					}
				}
			}
		}
		if !changed {
			break
		}
	}
}

// collectStmts collects local const, var, and short-var (`:=`) bindings inside
// a function body up to (not including) stopPos.
func (s *scope) collectStmts(stmts []ast.Stmt, stopPos token.Pos) {
	for _, st := range stmts {
		if stopPos.IsValid() && st.Pos() >= stopPos {
			break
		}
		switch x := st.(type) {
		case *ast.DeclStmt:
			s.collectDecls([]ast.Decl{x.Decl})
		case *ast.AssignStmt:
			if x.Tok != token.DEFINE && x.Tok != token.ASSIGN {
				continue
			}
			if len(x.Lhs) != len(x.Rhs) {
				continue
			}
			for i, lhs := range x.Lhs {
				ident, ok := lhs.(*ast.Ident)
				if !ok || ident.Name == "_" {
					continue
				}
				if v, ok := s.evalString(x.Rhs[i]); ok {
					s.strs[ident.Name] = v
				} else if n, ok := s.evalInt(x.Rhs[i]); ok {
					s.ints[ident.Name] = n
				} else if b, ok := s.evalBool(x.Rhs[i]); ok {
					s.bools[ident.Name] = b
				}
			}
		}
	}
}

func (s *scope) evalString(expr ast.Expr) (string, bool) {
	if expr == nil {
		return "", false
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return s.evalString(e.X)
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			v, err := strconv.Unquote(e.Value)
			return v, err == nil
		}
		if e.Kind == token.CHAR {
			v := constant.MakeFromLiteral(e.Value, token.CHAR, 0)
			if v.Kind() == constant.Int {
				if r, ok := constant.Int64Val(v); ok {
					return string(rune(r)), true
				}
			}
		}
		return "", false
	case *ast.Ident:
		return s.lookupStr(e.Name)
	case *ast.SelectorExpr: // a field of a table row, bound as "row.field"
		if x, ok := e.X.(*ast.Ident); ok {
			return s.lookupStr(x.Name + "." + e.Sel.Name)
		}
		return "", false
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		l, okL := s.evalString(e.X)
		r, okR := s.evalString(e.Y)
		if !okL || !okR {
			return "", false
		}
		return l + r, true
	case *ast.CallExpr:
		return s.evalStringCall(e)
	case *ast.SliceExpr:
		if e.Slice3 {
			return "", false
		}
		base, ok := s.evalString(e.X)
		if !ok {
			return "", false
		}
		lo, hi := 0, len(base)
		if e.Low != nil {
			lo, ok = s.evalInt(e.Low)
			if !ok {
				return "", false
			}
		}
		if e.High != nil {
			hi, ok = s.evalInt(e.High)
			if !ok {
				return "", false
			}
		}
		if lo < 0 || hi < lo || hi > len(base) {
			return "", false
		}
		return base[lo:hi], true
	default:
		return "", false
	}
}

func (s *scope) evalStringCall(call *ast.CallExpr) (string, bool) {
	// string(...) conversion
	if id, ok := call.Fun.(*ast.Ident); ok {
		if id.Name == "string" && len(call.Args) == 1 {
			return s.evalString(call.Args[0])
		}
		// Simple local repeat(byte, n) helper used in some test suites.
		if id.Name == "repeat" && len(call.Args) == 2 {
			ch, okC := s.evalString(call.Args[0])
			n, okN := s.evalInt(call.Args[1])
			if okC && okN && n >= 0 && n <= 1<<20 {
				return strings.Repeat(ch, n), true
			}
		}
		return "", false
	}

	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}

	// Handle two-level selectors like base64.StdEncoding.EncodeToString([]byte(...))
	if inner, ok := sel.X.(*ast.SelectorExpr); ok {
		if pkg, ok := inner.X.(*ast.Ident); ok && pkg.Name == "base64" && sel.Sel.Name == "EncodeToString" && len(call.Args) == 1 {
			raw, ok := s.evalBytes(call.Args[0])
			if !ok {
				return "", false
			}
			switch inner.Sel.Name {
			case "StdEncoding":
				return base64.StdEncoding.EncodeToString(raw), true
			case "RawStdEncoding":
				return base64.RawStdEncoding.EncodeToString(raw), true
			case "URLEncoding":
				return base64.URLEncoding.EncodeToString(raw), true
			case "RawURLEncoding":
				return base64.RawURLEncoding.EncodeToString(raw), true
			}
		}
		return "", false
	}

	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", false
	}
	switch pkg.Name + "." + sel.Sel.Name {
	case "strings.Repeat":
		if len(call.Args) != 2 {
			return "", false
		}
		str, okS := s.evalString(call.Args[0])
		n, okN := s.evalInt(call.Args[1])
		if !okS || !okN || n < 0 || len(str)*n > 1<<20 {
			return "", false
		}
		return strings.Repeat(str, n), true
	case "strings.ToUpper":
		if len(call.Args) == 1 {
			if str, ok := s.evalString(call.Args[0]); ok {
				return strings.ToUpper(str), true
			}
		}
	case "strings.ToLower":
		if len(call.Args) == 1 {
			if str, ok := s.evalString(call.Args[0]); ok {
				return strings.ToLower(str), true
			}
		}
	case "strings.Join":
		if len(call.Args) == 2 {
			parts, okP := s.evalStringSlice(call.Args[0])
			sep, okS := s.evalString(call.Args[1])
			if okP && okS {
				return strings.Join(parts, sep), true
			}
		}
	case "fmt.Sprintf":
		if len(call.Args) >= 1 {
			format, okF := s.evalString(call.Args[0])
			if !okF {
				return "", false
			}
			args := make([]any, 0, len(call.Args)-1)
			for _, a := range call.Args[1:] {
				if sv, ok := s.evalString(a); ok {
					args = append(args, sv)
				} else if iv, ok := s.evalInt(a); ok {
					args = append(args, iv)
				} else {
					return "", false
				}
			}
			return fmt.Sprintf(format, args...), true
		}
	}
	return "", false
}

func (s *scope) evalBytes(expr ast.Expr) ([]byte, bool) {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return nil, false
	}
	// []byte(str)
	if at, ok := call.Fun.(*ast.ArrayType); ok && at.Len == nil {
		if id, ok := at.Elt.(*ast.Ident); ok && id.Name == "byte" {
			if str, ok := s.evalString(call.Args[0]); ok {
				return []byte(str), true
			}
		}
	}
	return nil, false
}

func (s *scope) evalStringSlice(expr ast.Expr) ([]string, bool) {
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(cl.Elts))
	for _, elt := range cl.Elts {
		v, ok := s.evalString(elt)
		if !ok {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

func (s *scope) evalInt(expr ast.Expr) (int, bool) {
	if expr == nil {
		return 0, false
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return s.evalInt(e.X)
	case *ast.BasicLit:
		if e.Kind == token.INT {
			v := constant.MakeFromLiteral(e.Value, token.INT, 0)
			if i, ok := constant.Int64Val(v); ok {
				return int(i), true
			}
		}
		return 0, false
	case *ast.Ident:
		return s.lookupInt(e.Name)
	case *ast.UnaryExpr:
		v, ok := s.evalInt(e.X)
		if !ok {
			return 0, false
		}
		if e.Op == token.SUB {
			return -v, true
		}
		if e.Op == token.ADD {
			return v, true
		}
		return 0, false
	case *ast.BinaryExpr:
		l, okL := s.evalInt(e.X)
		r, okR := s.evalInt(e.Y)
		if !okL || !okR {
			return 0, false
		}
		switch e.Op {
		case token.ADD:
			return l + r, true
		case token.SUB:
			return l - r, true
		case token.MUL:
			return l * r, true
		case token.QUO:
			if r == 0 {
				return 0, false
			}
			return l / r, true
		}
		return 0, false
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "len" && len(e.Args) == 1 {
			if str, ok := s.evalString(e.Args[0]); ok {
				return len(str), true
			}
		}
		return 0, false
	default:
		return 0, false
	}
}

func (s *scope) evalBool(expr ast.Expr) (bool, bool) {
	id, ok := expr.(*ast.Ident)
	if !ok {
		return false, false
	}
	switch id.Name {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return s.lookupBool(id.Name)
	}
}

// evalSpans parses a []Span{{Start, End}, ...} composite literal.
func (s *scope) evalSpans(expr ast.Expr) ([]Span, bool) {
	if id, ok := expr.(*ast.Ident); ok && id.Name == "nil" {
		return nil, true
	}
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return nil, false
	}
	spans := make([]Span, 0, len(cl.Elts))
	for _, elt := range cl.Elts {
		ec, ok := elt.(*ast.CompositeLit)
		if !ok {
			return nil, false
		}
		var start, end int
		var hasStart, hasEnd bool
		if len(ec.Elts) == 2 {
			if _, keyed := ec.Elts[0].(*ast.KeyValueExpr); !keyed {
				start, hasStart = s.evalInt(ec.Elts[0])
				end, hasEnd = s.evalInt(ec.Elts[1])
			} else {
				for _, kv := range ec.Elts {
					k, ok := kv.(*ast.KeyValueExpr)
					if !ok {
						return nil, false
					}
					name, ok := k.Key.(*ast.Ident)
					if !ok {
						return nil, false
					}
					switch name.Name {
					case "Start":
						start, hasStart = s.evalInt(k.Value)
					case "End":
						end, hasEnd = s.evalInt(k.Value)
					}
				}
			}
		}
		if !hasStart || !hasEnd {
			return nil, false
		}
		spans = append(spans, Span{Start: start, End: end})
	}
	return spans, true
}
