package engine

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// ObjectFinding records one secret found while walking an object.
type ObjectFinding struct {
	Path string
	Rule string
}

// Object returns a deep copy of v with secrets replaced by Marker. Input and
// output never share maps or slices, and v is never modified.
func Object(v any) (any, error) { return Rules{}.Object(v) }

func (r Rules) Object(v any) (any, error) {
	w := walker{rules: r}
	out, _, err := w.walk(v, walkCtx{})
	if err != nil {
		return nil, r.safeError(err)
	}
	return out, nil
}

// FindObject returns the secrets Object would hide in v, sorted by path.
func FindObject(v any) ([]ObjectFinding, error) {
	return Rules{}.FindObject(v)
}

func (r Rules) FindObject(v any) ([]ObjectFinding, error) {
	r.IDs = nil // Findings have no replacement text.
	w := walker{rules: r, collect: true}
	if _, _, err := w.walk(v, walkCtx{}); err != nil {
		return nil, r.safeError(err)
	}
	slices.SortStableFunc(w.findings, func(a, b ObjectFinding) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Rule, b.Rule))
	})
	return slices.Compact(w.findings), nil
}

type pathStep struct {
	key   string
	index int // >= 0 for slice index, -1 for map key
}

type walkError struct {
	msg   string
	steps []pathStep // collected in reverse while unwinding
}

func (e *walkError) format() error {
	if len(e.steps) == 0 {
		return errors.New(e.msg)
	}
	slices.Reverse(e.steps)
	return fmt.Errorf("%s at %s", e.msg, formatPath(e.steps))
}

func (r Rules) safeError(e *walkError) error {
	err := e.format()
	if r.known != nil && r.known.contains(err.Error()) {
		return errors.New("redact: cannot process object")
	}
	return err
}

type walkCtx struct {
	custom     bool
	depth      int
	directRule string
	// header is the start of the line, such as "Authorization: ", if the value
	// is that of an HTTP header with credentials in it.
	header string
	// hide is what to hide in a string, when the list it is in says so. If it
	// is empty but not nil, the string is a value for a ConfigMap.
	hide []Finding
	// inList says that the value is an element of a list, all of which is one
	// argument or variable.
	inList bool
	// A container's command and args form one list, split at offset.
	arguments map[int][]Finding
	offset    int
	// weak is the class of a name that only may hold a secret, or classNone.
	weak class
	// env says that such a name is in capitals, as in an environment.
	env          bool
	secretData   bool
	pluralStrong bool
	// secretKeys says that the map is called so, as in a Bitnami chart.
	secretKeys   bool
	directHide   bool
	directNoNum  bool
	inSecretList bool
	// strong says that the name of a list tells for sure that it holds secrets.
	strong bool
	// Carry flag context across the command/args boundary.
	flags    argumentFlags
	argsOnly bool // container uses the entrypoint from its image
}

const cycleDepth = 32

// containerID identifies a live map or non-empty slice on the active walk stack.
type containerID struct {
	ptr uintptr
	n   int // slice length, or -1 for maps
}

type walker struct {
	rules    Rules
	collect  bool
	findings []ObjectFinding
	path     []pathStep
	active   map[containerID]struct{}
}

func (w *walker) enterContainer(v any, n int) (containerID, bool) {
	id := containerID{ptr: reflect.ValueOf(v).Pointer(), n: n}
	if w.active == nil {
		w.active = make(map[containerID]struct{}, 16)
	}
	if _, exists := w.active[id]; exists {
		return containerID{}, false
	}
	w.active[id] = struct{}{}
	return id, true
}

func (w *walker) leave(id containerID) {
	delete(w.active, id)
}

func (w *walker) record(rule string) {
	if !w.collect {
		return
	}
	p := "$"
	if len(w.path) > 0 {
		p = formatPath(w.path)
	}
	w.findings = append(w.findings, ObjectFinding{Path: w.rules.Diagnostic(p), Rule: w.rules.Diagnostic(rule)})
}

func (w *walker) walk(v any, ctx walkCtx) (any, bool, *walkError) {
	switch x := v.(type) {
	case nil, bool:
		return v, false, nil
	case string:
		out, changed := w.walkString(x, ctx)
		return out, changed, nil
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, uintptr:
		return w.walkNumber(v, ctx)
	case float32:
		if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
			return nil, false, &walkError{msg: "redact: non-finite float32"}
		}
		return w.walkNumber(v, ctx)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, false, &walkError{msg: "redact: non-finite float64"}
		}
		return w.walkNumber(v, ctx)
	case json.Number:
		if !isJSONNumber(string(x)) {
			return nil, false, &walkError{msg: "redact: invalid json.Number"}
		}
		return w.walkNumber(v, ctx)
	case map[string]any:
		return w.walkMap(x, ctx)
	case []any:
		return w.walkSlice(x, ctx)
	case map[string]string:
		return w.walkStringMap(x, ctx)
	case []string:
		return w.walkStringSlice(x, ctx)
	case []map[string]any:
		return w.walkMapSlice(x, ctx)
	default:
		return nil, false, &walkError{msg: fmt.Sprintf("redact: unsupported type %T", v)}
	}
}

func isNumber(v any) bool {
	switch v.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, uintptr, float32, float64, json.Number:
		return true
	}
	return false
}

func (w *walker) walkNumber(v any, ctx walkCtx) (any, bool, *walkError) {
	if m := w.rules.known; m != nil {
		// walk has already checked for invalid numbers. Use the same spelling
		// that will be written, even for large float64s and json.Number.
		raw, _ := json.Marshal(v)
		if m.contains(string(raw)) {
			w.record(knownValue)
			return w.rules.IDs.marker(string(raw)), true, nil
		}
	}
	if ctx.custom {
		w.record(customField)
		return w.numberMarker(v), true, nil
	}
	if ctx.secretData {
		w.record("kubernetes-secret")
		return w.numberMarker(v), true, nil
	}
	if ctx.directHide && !ctx.directNoNum || ctx.pluralStrong && len(fmt.Sprint(v)) >= 4 {
		w.record(cmp.Or(ctx.directRule, "named-value"))
		return w.numberMarker(v), true, nil
	}
	if ctx.weak == classCode && isCode(fmt.Sprint(v)) {
		w.record("named-value")
		return w.numberMarker(v), true, nil
	}
	return v, false, nil
}

func (w *walker) numberMarker(v any) string {
	if w.rules.IDs == nil {
		return Marker
	}
	return w.rules.IDs.marker(fmt.Sprint(v))
}

func (w *walker) walkString(s string, ctx walkCtx) (string, bool) {
	if ctx.custom {
		if s == "" || IsMarker(s) {
			return s, false
		}
		w.record(customField)
		return w.rules.IDs.marker(s), true
	}
	i, j := shellDefault(s)
	// A template that a built-in rule preserves may itself contain an
	// explicitly configured token. Check the original string before
	// dropping its outer part or exempting the template.
	if (w.rules.idx != nil || w.rules.known != nil) && (ctx.secretData || i > 0 && (ctx.directHide || ctx.pluralStrong)) {
		for _, f := range w.rules.Find(s) {
			if f.Rule == knownValue || f.Rule == customField || strings.HasPrefix(f.Rule, "custom.") {
				w.record(f.Rule)
				return w.rules.IDs.marker(s), true
			}
		}
	}
	if ctx.secretData {
		if i == 0 {
			j = len(s)
		}
		if v := s[i:j]; v == "" || IsMarker(v) || len(v) <= maxHarmlessLen && isTemplate(v) {
			return s, false
		}
		w.record(cmp.Or(ctx.directRule, "kubernetes-secret"))
		return s[:i] + w.rules.IDs.marker(s[i:j]) + s[j:], true
	}
	if i > 0 && (ctx.directHide || ctx.pluralStrong) {
		if out, changed := w.walkString(s[i:j], ctx); changed {
			return s[:i] + out + s[j:], true
		}
		return s, false
	}
	if (ctx.directHide || ctx.pluralStrong) && !harmless(s) {
		rule := "named-value"
		if ctx.directHide {
			rule = ctx.directRule
		}
		w.record(rule)
		return w.rules.IDs.marker(s), true
	}
	if len(ctx.hide) > 0 {
		w.record("command-password")
		fs := w.rules.Find(s)
		for i, f := range fs {
			if w.collect && !slices.ContainsFunc(fs[:i], func(o Finding) bool { return o.Rule == f.Rule }) {
				w.record(f.Rule)
			}
		}
		return w.rules.render(s, append(fs, ctx.hide...)), true
	}
	if ctx.weak.maybe() && ctx.weak.fitsValue(s, ctx.env) {
		w.record("named-value")
		return w.rules.IDs.marker(s), true
	}
	if doc := strings.Trim(s, " \t\r\n"); looksLikeJSONContainer(doc) {
		raw := []byte(doc)
		if parsed, err := decodeAt(raw, ctx.depth); err == nil {
			nFindings := len(w.findings)
			redacted, changed, werr := w.walk(parsed, walkCtx{depth: ctx.depth})
			// A literal may span JSON syntax, or occur in an escaped key.
			// Never fall back to scanning raw bytes after a key error.
			if m := w.rules.known; m != nil && (werr != nil || m.spansJSON(s)) {
				w.findings = w.findings[:nFindings]
				w.record(knownValue)
				return w.rules.IDs.marker(s), true
			}
			if werr == nil {
				if w.collect || !changed {
					return s, false
				}
				indent := ""
				if strings.ContainsAny(doc, "\r\n") {
					indent = "  "
				}
				if enc, err := Encode(redacted, indent); err == nil {
					before, after, _ := strings.Cut(s, doc)
					return before + string(enc) + after, true
				}
			}
			w.findings = w.findings[:nFindings]
		}
	}
	var fs []Finding
	var rules []string
	// separator is the one of a flag and its value in one argument of a list.
	separator := -1
	if ctx.inList && strings.HasPrefix(s, "--") {
		if separator = strings.IndexAny(s, "= \n"); separator > 0 && s[separator] != '=' {
			separator = -1
		}
	}
	for _, f := range w.rules.Find(ctx.header + s) {
		if ctx.hide != nil && f.Rule == "kubectl-secret" {
			continue // of a ConfigMap
		}
		if n := len(ctx.header); f.End > n {
			if w.collect && !slices.Contains(rules, f.Rule) {
				rules = append(rules, f.Rule)
				w.record(f.Rule)
			}
			f.Start, f.End = max(f.Start-n, 0), f.End-n
			if f.Rule != knownValue && separator > 0 && f.Start-1 == separator && !strings.Contains(s[f.End:], "\n") && (!strings.Contains(s, " ") || !strings.Contains(s[f.End:], "=")) {
				f.End = len(s) // --password=blue river, or blue&x=river
			}
			fs = append(fs, f)
		}
	}
	if w.collect || len(fs) == 0 {
		return s, false
	}
	out := w.rules.render(s, fs)
	return out, out != s
}

// The nested walk covers matches inside ordinary JSON strings. A literal
// crossing syntax or touching an escape can disappear during decoding while
// leaving part of its value visible. In that case hide the enclosing string.
func (m *secrets) spansJSON(s string) bool {
	// decodeAt already validated the document. Walk just the quote and
	// escape boundaries up to each match, in order.
	quoted := false
	i := 0
	for _, f := range m.find(s, nil, false) {
		for i < f.Start {
			switch s[i] {
			case '"':
				quoted = !quoted
			case '\\':
				i++
				if s[i] == 'u' {
					i += 4
				}
			}
			i++
		}
		if !quoted || i > f.Start || strings.ContainsAny(s[f.Start:f.End], "\\\"") {
			return true
		}
		i = f.End
	}
	return false
}

func (w *walker) walkMap(m map[string]any, ctx walkCtx) (map[string]any, bool, *walkError) {
	if ctx.depth >= maxDepth {
		return nil, false, &walkError{msg: "redact: nesting exceeds limit"}
	}
	if m == nil {
		return nil, false, nil
	}
	var id containerID
	if ctx.depth >= cycleDepth && len(m) > 0 {
		var ok bool
		id, ok = w.enterContainer(m, -1)
		if !ok {
			return nil, false, &walkError{msg: "redact: cyclic reference"}
		}
	}
	if isFieldSchema(m) || ctx.secretKeys && namesKeys(m) {
		ctx.pluralStrong = false
	}
	kind, _ := m["kind"].(string)
	isSecret := ctx.inSecretList && (kind == "" || kind == "Secret") || isK8sSecret(m)
	isSecretList := isK8sSecretList(m)

	var out map[string]any
	if !w.collect {
		out = make(map[string]any, len(m))
	}
	changed := false
	// An option in args can determine how to read a value in command
	// (http -a TOKEN followed by -A bearer), and vice versa.
	var arguments map[int][]Finding
	var cmd []string
	if m["command"] != nil && m["args"] != nil {
		cmd = commandList(m["command"])
		if len(cmd) > 0 {
			if args := commandList(m["args"]); len(args) > 0 {
				arguments = commandArguments(slices.Concat(cmd, args), false)
			}
		}
	}
	var pair fieldPair
	for k, val := range m {
		if m := w.rules.known; m != nil && m.contains(k) {
			return nil, false, &walkError{msg: "redact: known secret in object key"}
		}
		in := ctx
		if isMap(val) {
			in.pluralStrong = false // an object that describes one of the secrets
		}
		s, _ := val.(string)
		child := mapFieldCtx(in, k, isSecret, isSecretList, pairNameAny(m, k), s)
		if k == "command" || k == "args" {
			child.arguments = arguments
			child.argsOnly = k == "args" && len(cmd) == 0 && m["image"] != nil
			if k == "args" && len(cmd) > 0 {
				child.offset = len(cmd)
				for _, arg := range cmd {
					child.flags.advance(arg)
				}
			}
		}
		for _, f := range pairNames(k) {
			if s, ok := m[f].(string); ok && child.header == "" {
				child.header = headerLine(s)
			}
		}
		if k == "secretKey" && isMap(m["remoteRef"]) && !ctx.secretData {
			// In an ExternalSecret this is the name of a key.
			child = walkCtx{depth: ctx.depth + 1}
		}
		if s, ok := val.(string); ok && !ctx.secretData && namesSecretKey(m, k, s) {
			child = walkCtx{depth: ctx.depth + 1}
		}
		child.custom = w.rules.idx != nil && w.rules.idx.fields != nil && customValue(w.rules.idx, m, k, ctx.custom, &pair)
		if w.collect {
			w.path = append(w.path, pathStep{key: k, index: -1})
		}
		rv, ch, err := w.walk(val, child)
		if w.collect {
			w.path = w.path[:len(w.path)-1]
		}
		if err != nil {
			err.steps = append(err.steps, pathStep{key: k, index: -1})
			return nil, false, err
		}
		if ch {
			changed = true
		}
		if !w.collect {
			out[k] = rv
		}
	}
	if id.ptr != 0 {
		w.leave(id)
	}
	return out, changed, nil
}

// namesSecretKey reports whether field k of m, with value s, is the name of a
// key in the Kubernetes Secret that the field before it names, as in
// apiKeySecret: openai, apiKeySecretKey: api-key.
func namesSecretKey(m map[string]any, k, s string) bool {
	secret, ok := strings.CutSuffix(k, "Key")
	if !ok || len(secret) <= len("Secret") || !strings.HasSuffix(secret, "Secret") || s == "" {
		return false
	}
	name, _ := m[secret].(string)
	// A credential field such as clientSecret is never evidence of a
	// Kubernetes reference, even when its value looks like an example.
	if c, _ := classifyAny(secret); c.likely() || name == "" || Text(secret+"="+name) != secret+"="+name {
		return false // the field before it holds a secret itself
	}
	return isSecretKeyName(s)
}

// namesKeys reports whether m, called secretKeys, has the names of the keys in a
// Secret, as in adminPasswordKey: postgres-password.
func namesKeys(m map[string]any) bool {
	for k, v := range m {
		if s, ok := v.(string); !ok || !strings.HasSuffix(k, "Key") || !isSecretKeyName(s) {
			return false
		}
	}
	return true
}

// isSecretKeyName reports whether s can be the name of a key that a person chose.
func isSecretKeyName(s string) bool {
	if len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlpha(s[i]) && s[i] != '-' && s[i] != '_' && s[i] != '.' {
			return false
		}
	}
	return true
}

// isFieldSchema reports whether m describes a field, as a JSON Schema does for
// one called secretKeys, and so holds none of its values.
func isFieldSchema(m map[string]any) bool {
	switch m["type"] {
	case "string", "object", "array", "integer", "number", "boolean":
		return m["value"] == nil
	}
	return false
}

func (w *walker) walkStringMap(m map[string]string, ctx walkCtx) (map[string]string, bool, *walkError) {
	if ctx.depth >= maxDepth {
		return nil, false, &walkError{msg: "redact: nesting exceeds limit"}
	}
	if m == nil {
		return nil, false, nil
	}
	isSecret := ctx.inSecretList || (m["kind"] == "Secret" && (m["apiVersion"] == "" || m["apiVersion"] == "v1"))

	var out map[string]string
	if !w.collect {
		out = make(map[string]string, len(m))
	}
	changed := false
	var pair fieldPair
	for k, val := range m {
		if m := w.rules.known; m != nil && m.contains(k) {
			return nil, false, &walkError{msg: "redact: known secret in object key"}
		}
		child := mapFieldCtx(ctx, k, isSecret, false, pairNameString(m, k), val)
		for _, f := range pairNames(k) {
			if child.header == "" {
				child.header = headerLine(m[f])
			}
		}
		child.custom = w.rules.idx != nil && w.rules.idx.fields != nil && customValue(w.rules.idx, m, k, ctx.custom, &pair)
		if w.collect {
			w.path = append(w.path, pathStep{key: k, index: -1})
		}
		rs, ch := w.walkString(val, child)
		if w.collect {
			w.path = w.path[:len(w.path)-1]
		}
		if ch {
			changed = true
		}
		if !w.collect {
			out[k] = rs
		}
	}
	return out, changed, nil
}

// headerLine returns how a line with the header name starts, for headers that
// hold credentials.
func headerLine(name string) string {
	switch {
	case eqFold(name, "authorization"), eqFold(name, "proxy-authorization"):
		return "Authorization: "
	case eqFold(name, "cookie"):
		return "Cookie: "
	case eqFold(name, "set-cookie"):
		return "Set-Cookie: "
	case strings.HasPrefix(name, "BUNDLE_") && strings.Contains(name, "__"): // user:password for a host
		return "BUNDLE_A__B="
	}
	return ""
}

// mapFieldCtx returns how to walk the value of the field k. pair is the name
// beside it, if the field is the value of a pair.
func mapFieldCtx(ctx walkCtx, k string, isSecret, isSecretList bool, pair, value string) walkCtx {
	child := walkCtx{depth: ctx.depth + 1, header: headerLine(k)}
	if ctx.secretData || (isSecret && (k == "data" || k == "stringData")) {
		child.secretData = true
		return child
	}
	if registryField(k) && value != "" && registryDataEnd(value) == len(value) {
		child.secretData, child.directRule = true, "docker-config"
		return child
	}
	if ctx.directHide && eqFold(k, "value") {
		// "password": {"value": "…", "type": "string"}
		child.directHide, child.directNoNum, child.directRule = true, ctx.directNoNum, ctx.directRule
		child.pluralStrong = ctx.pluralStrong
		return child
	}
	if ctx.weak.maybe() && eqFold(k, "value") {
		child.weak, child.env = ctx.weak, ctx.env
		return child
	}
	name := k
	if pair != "" {
		name = pair
	}
	if !ctx.pluralStrong && isPublicValue(name, value) {
		return child
	}
	switch c, plural := classifyAny(name); {
	case c == classReference:
	case c.likely() || pair != "" && c == classSecret,
		c == classNone && len(value) >= minOpaqueLen && compoundField(name) && opaqueLength(value) == len(value):
		child.directHide = true
		child.directNoNum = plural
		child.directRule = "named-value"
		child.strong = c == classStrong
		child.pluralStrong = ctx.pluralStrong || child.strong && plural
		child.secretKeys = k == "secretKeys"
	default:
		child.weak, child.env = c, len(name) > len("_KEY") && isAllUpperName(name)
		child.pluralStrong = ctx.pluralStrong
	}
	if isSecretList && k == "items" {
		child.inSecretList = true
	}
	return child
}

func (w *walker) walkSlice(s []any, ctx walkCtx) ([]any, bool, *walkError) {
	if ctx.depth >= maxDepth {
		return nil, false, &walkError{msg: "redact: nesting exceeds limit"}
	}
	if s == nil {
		return nil, false, nil
	}
	var id containerID
	if ctx.depth >= cycleDepth && len(s) > 0 {
		var ok bool
		id, ok = w.enterContainer(s, len(s))
		if !ok {
			return nil, false, &walkError{msg: "redact: cyclic reference"}
		}
	}
	var out []any
	if !w.collect {
		out = make([]any, len(s))
	}
	changed := false
	flags := ctx.flags
	arguments := ctx.arguments
	if arguments == nil && len(s) >= 2 && slices.ContainsFunc(s, func(e any) bool { arg, ok := e.(string); return ok && isKnownCommand(arg) }) {
		arguments = commandArguments(anyStrings(s), ctx.argsOnly)
	}
	for i, elem := range s {
		elemCtx := ctx.element(elem)
		var handled bool
		elemCtx.hide, handled = arguments[ctx.offset+i]
		str, ok := elem.(string)
		if flags.hides(str, handled) && (ok && !isOption(str) || isNumber(elem)) {
			elemCtx.directHide, elemCtx.directNoNum = true, false
			if elemCtx.directRule == "" {
				elemCtx.directRule = "named-value"
			}
		}
		if w.collect {
			w.path = append(w.path, pathStep{index: i})
		}
		rv, ch, err := w.walk(elem, elemCtx)
		if w.collect {
			w.path = w.path[:len(w.path)-1]
		}
		if err != nil {
			err.steps = append(err.steps, pathStep{index: i})
			return nil, false, err
		}
		if ch {
			changed = true
		}
		if !w.collect {
			out[i] = rv
		}
	}
	if id.ptr != 0 {
		w.leave(id)
	}
	return out, changed, nil
}

func (w *walker) walkStringSlice(s []string, ctx walkCtx) ([]string, bool, *walkError) {
	if ctx.depth >= maxDepth {
		return nil, false, &walkError{msg: "redact: nesting exceeds limit"}
	}
	if s == nil {
		return nil, false, nil
	}
	var out []string
	if !w.collect {
		out = make([]string, len(s))
	}
	changed := false
	flags := ctx.flags
	arguments := ctx.arguments
	if arguments == nil && len(s) >= 2 && slices.ContainsFunc(s, isKnownCommand) {
		arguments = commandArguments(s, ctx.argsOnly)
	}
	for i, elem := range s {
		elemCtx := ctx.element(elem)
		var handled bool
		elemCtx.hide, handled = arguments[ctx.offset+i]
		if flags.hides(elem, handled) && !isOption(elem) {
			elemCtx.directHide = true
			if elemCtx.directRule == "" {
				elemCtx.directRule = "named-value"
			}
		}
		if w.collect {
			w.path = append(w.path, pathStep{index: i})
		}
		rs, ch := w.walkString(elem, elemCtx)
		if w.collect {
			w.path = w.path[:len(w.path)-1]
		}
		if ch {
			changed = true
		}
		if !w.collect {
			out[i] = rs
		}
	}
	return out, changed, nil
}

func (w *walker) walkMapSlice(s []map[string]any, ctx walkCtx) ([]map[string]any, bool, *walkError) {
	if ctx.depth >= maxDepth {
		return nil, false, &walkError{msg: "redact: nesting exceeds limit"}
	}
	if s == nil {
		return nil, false, nil
	}
	var id containerID
	if ctx.depth >= cycleDepth && len(s) > 0 {
		var ok bool
		id, ok = w.enterContainer(s, len(s))
		if !ok {
			return nil, false, &walkError{msg: "redact: cyclic reference"}
		}
	}
	var out []map[string]any
	if !w.collect {
		out = make([]map[string]any, len(s))
	}
	changed := false
	for i, m := range s {
		elemCtx := ctx.element(m)
		if w.collect {
			w.path = append(w.path, pathStep{index: i})
		}
		rm, ch, err := w.walkMap(m, elemCtx)
		if w.collect {
			w.path = w.path[:len(w.path)-1]
		}
		if err != nil {
			err.steps = append(err.steps, pathStep{index: i})
			return nil, false, err
		}
		if ch {
			changed = true
		}
		if !w.collect {
			out[i] = rm
		}
	}
	if id.ptr != 0 {
		w.leave(id)
	}
	return out, changed, nil
}

// element returns the context for elem in a list whose context is ctx.
func (ctx walkCtx) element(elem any) walkCtx {
	e := walkCtx{
		custom:       ctx.custom && !isContainer(elem),
		depth:        ctx.depth + 1,
		secretData:   ctx.secretData,
		inSecretList: ctx.inSecretList,
		pluralStrong: ctx.pluralStrong && !isContainer(elem),
		strong:       ctx.strong,
		inList:       true,
	}
	if !isContainer(elem) {
		e.weak, e.env = ctx.weak, ctx.env
	}
	if ctx.directHide && ctx.directNoNum && !ctx.strong && !isContainer(elem) {
		e.weak = classToken // tokens can be the words of a text
	} else if !isMap(elem) || ctx.strong {
		e.directHide, e.directNoNum, e.directRule = ctx.directHide, ctx.directNoNum, ctx.directRule
		if ctx.strong {
			e.directNoNum = false // in a list, a number is a value and not a count
		}
		e.header = ctx.header
	}
	return e
}

func commandList(v any) []string {
	switch v := v.(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []string:
		return v
	case []any:
		return anyStrings(v)
	}
	return nil
}

func anyStrings(s []any) []string {
	list := make([]string, len(s))
	for i := range s {
		list[i], _ = s[i].(string)
	}
	return list
}

func isMap(v any) bool {
	switch v.(type) {
	case map[string]any, map[string]string:
		return true
	}
	return false
}

func isContainer(v any) bool {
	switch v.(type) {
	case map[string]any, []any, map[string]string, []string, []map[string]any:
		return true
	default:
		return false
	}
}

func isV1API(m map[string]any) bool {
	v, ok := m["apiVersion"]
	if !ok || v == nil {
		return true
	}
	s, ok := v.(string)
	return ok && (s == "" || s == "v1")
}

func isK8sSecret(m map[string]any) bool {
	k, ok := m["kind"].(string)
	return ok && k == "Secret" && isV1API(m) && !describesSecret(m)
}

// describesSecret reports whether m only says something about a Secret, as a
// node of a graph does: {"kind": "Secret", "name": "db", "data": {"keys": 3}}.
// In the data of a Secret itself, every value is a string.
func describesSecret(m map[string]any) bool {
	if _, named := m["name"].(string); !named || m["apiVersion"] != nil || m["metadata"] != nil {
		return false
	}
	data, _ := m["data"].(map[string]any)
	for _, v := range data {
		switch v.(type) {
		case nil, string, []byte:
		default:
			return true
		}
	}
	return false
}

func isK8sSecretList(m map[string]any) bool {
	k, ok := m["kind"].(string)
	return ok && k == "SecretList" && isV1API(m)
}

// Scan for a paired name only when a value key is present, at most once
// per map even if several keys end in "value".
type fieldPair struct{ checked, match bool }

func customValue[V any](x *index, m map[string]V, k string, wrapped bool, pair *fieldPair) bool {
	if x.hasField(k) || wrapped && eqFold(k, "value") {
		return true
	}
	if !pairValueName(k) {
		return false
	}
	if pair.checked {
		return pair.match
	}
	pair.checked = true
	for name, v := range m {
		if eqFold(name, "name") || eqFold(name, "key") {
			// Parameter Store can put the name at the end of a path.
			if s, ok := any(v).(string); ok && x.hasField(s[strings.LastIndexByte(s, '/')+1:]) {
				pair.match = true
				break
			}
		}
	}
	return pair.match
}

// pairNames returns the fields that may name what the field valKey holds, as in
// {"name": "DB_PASSWORD", "value": "…"}.
func pairNames(valKey string) []string {
	switch valKey {
	case "value":
		return []string{"name", "key"}
	case "Value":
		return []string{"Name", "Key"}
	}
	return nil
}

// classifyAny is classify for a name in any language.
func classifyAny(name string) (c class, plural bool) {
	if c, plural = classify(name); c == classNone && isForeignPassword(name) {
		if c = classStrong; isForeignKey(name) {
			c = classWeak
		}
	} else if c == classSecret && isAllUpperName(name) {
		c = classToken // DB_SECRET, as in an environment
	}
	return c, plural
}

// pairNameAny returns the name of the pair in m that valKey is the value of, if
// the name says that it may be a secret.
func pairNameAny(m map[string]any, valKey string) string {
	for _, k := range pairNames(valKey) {
		if s, ok := m[k].(string); ok {
			if c, _ := classifyAny(s); c.maybe() {
				return s
			}
		}
	}
	return ""
}

func pairNameString(m map[string]string, valKey string) string {
	for _, k := range pairNames(valKey) {
		if c, _ := classifyAny(m[k]); c.maybe() {
			return m[k]
		}
	}
	return ""
}

type argumentFlags struct {
	prev    string
	stopped bool
	wrapper bool
}

func (f *argumentFlags) advance(value string) {
	if f.prev == "" {
		switch commandName(value) {
		case "tini", "dumb-init", "env":
			f.wrapper = true
		}
	}
	if value == "--" {
		// For an init wrapper, the first separator introduces the child.
		f.stopped, f.wrapper = !f.wrapper, false
	}
	f.prev = value
}

func (f *argumentFlags) hides(value string, handled bool) bool {
	arg := f.prev
	f.advance(value)
	// Weak flags yield to the command parser (HTTPie --auth can be
	// just a username). Keep strong flags protected in nested commands.
	if (arg == "--auth" || arg == "--bearer") && (f.stopped || handled) {
		return false
	}
	if arg == "--bearer" {
		return len(value) >= 16 && looksRandom(value)
	}
	if arg == "--auth" {
		return classWeak.fits(value)
	}
	return flagHidesValue(arg, value)
}

func flagHidesValue(arg, value string) bool {
	if !strings.HasPrefix(arg, "-") {
		return false
	}
	name := arg[1:]
	if strings.HasPrefix(name, "-") {
		name = name[1:]
	}
	if name == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, "= \t\r\n") {
		return false
	}
	c, _ := classify(name)
	switch c {
	case classAbbrev, classVerifier, classDeviceCode, classFernet:
		return c.fits(value)
	}
	return c.likely() || c == classCode || name == "pw"
}

func looksLikeJSONContainer(s string) bool {
	return len(s) >= 2 && (s[0] == '{' && s[len(s)-1] == '}' || s[0] == '[' && s[len(s)-1] == ']')
}

func formatPath(steps []pathStep) string {
	var b strings.Builder
	for _, s := range steps {
		if s.index >= 0 {
			b.WriteByte('[')
			b.WriteString(strconv.Itoa(s.index))
			b.WriteByte(']')
			continue
		}
		if isSimpleKey(s.key) {
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s.key)
		} else {
			b.WriteByte('[')
			b.WriteString(strconv.Quote(s.key))
			b.WriteByte(']')
		}
	}
	return b.String()
}

func isSimpleKey(k string) bool {
	if k == "" {
		return false
	}
	if !isLower(k[0]) && !isUpper(k[0]) && k[0] != '_' {
		return false
	}
	for i := 1; i < len(k); i++ {
		if !isWord(k[i]) {
			return false
		}
	}
	return true
}
