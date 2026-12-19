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
func Object(v any) (any, error) {
	var w walker
	out, _, err := w.walk(v, walkCtx{})
	if err != nil {
		return nil, err.format()
	}
	return out, nil
}

// FindObject returns the secrets Object would hide in v, sorted by path.
func FindObject(v any) ([]ObjectFinding, error) {
	w := walker{collect: true}
	if _, _, err := w.walk(v, walkCtx{}); err != nil {
		return nil, err.format()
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

type walkCtx struct {
	depth      int
	directRule string
	// header is the start of the line, such as "Authorization: ", if the value
	// is that of an HTTP header with credentials in it.
	header string
	// hide is what to hide in a string, when the list it is in says so.
	hide []Finding
	// command is the prefix of a known command that an args list belongs to.
	command []string
	// weak is the class of a name that only may hold a secret, or classNone.
	weak         class
	secretData   bool
	pluralStrong bool
	directHide   bool
	directNoNum  bool
	inSecretList bool
	// strong says that the name of a list tells for sure that it holds secrets.
	strong bool
	// flagHidesFirst says the preceding command list ends with a secret flag.
	flagHidesFirst bool
}

const cycleDepth = 32

// containerID identifies a live map or non-empty slice on the active walk stack.
type containerID struct {
	ptr uintptr
	n   int // slice length, or -1 for maps
}

type walker struct {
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
	w.findings = append(w.findings, ObjectFinding{Path: p, Rule: rule})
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

func (w *walker) walkNumber(v any, ctx walkCtx) (any, bool, *walkError) {
	if ctx.secretData {
		w.record("kubernetes-secret")
		return Marker, true, nil
	}
	if ctx.directHide && !ctx.directNoNum {
		w.record(ctx.directRule)
		return Marker, true, nil
	}
	return v, false, nil
}

func (w *walker) walkString(s string, ctx walkCtx) (string, bool) {
	if ctx.secretData {
		if s == "" || s == Marker {
			return s, false
		}
		w.record("kubernetes-secret")
		return Marker, true
	}
	if i := shellDefault(s); i > 0 && (ctx.directHide || ctx.pluralStrong) {
		if out, changed := w.walkString(s[i:len(s)-1], ctx); changed {
			return s[:i] + out + "}", true
		}
		return s, false
	}
	if (ctx.directHide || ctx.pluralStrong) && !harmless(s) {
		rule := "named-value"
		if ctx.directHide {
			rule = ctx.directRule
		}
		w.record(rule)
		return Marker, s != Marker
	}
	if len(ctx.hide) > 0 {
		w.record("command-password")
		return render(s, ctx.hide), true
	}
	if ctx.weak.maybe() && ctx.weak.fits(s) {
		w.record("named-value")
		return Marker, true
	}
	if doc := strings.Trim(s, " \t\r\n"); looksLikeJSONContainer(doc) {
		raw := []byte(doc)
		if parsed, err := decodeAt(raw, ctx.depth); err == nil {
			nFindings := len(w.findings)
			redacted, changed, werr := w.walk(parsed, walkCtx{depth: ctx.depth})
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
	line := ctx.header + s
	if w.collect {
		for _, f := range Find(line) {
			w.record(f.Rule)
		}
		return s, false
	}
	out := Text(line)[len(ctx.header):]
	return out, out != s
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
	isSecret := ctx.inSecretList || isK8sSecret(m)
	isSecretList := isK8sSecretList(m)

	var out map[string]any
	if !w.collect {
		out = make(map[string]any, len(m))
	}
	changed := false
	for k, val := range m {
		pc, pplural, isPair := pairNameAny(m, k)
		in := ctx
		if isMap(val) {
			in.pluralStrong = false // an object that describes one of the secrets
		}
		child := mapFieldCtx(in, k, isSecret, isSecretList, pc, pplural, isPair)
		if k == "args" {
			if cmd, ok := m["command"]; ok {
				child.command = knownCommandList(cmd) // as in a container
				child.flagHidesFirst = flagHidesNext(lastString(cmd))
			}
		}
		for _, f := range pairNames(k) {
			if s, ok := m[f].(string); ok && child.header == "" {
				child.header = headerLine(s)
			}
		}
		if _, ok := m["remoteRef"].(map[string]any); ok && k == "secretKey" && !ctx.secretData {
			// In an ExternalSecret this is the name of a key.
			child = walkCtx{depth: ctx.depth + 1}
		}
		if w.collect {
			w.path = append(w.path, pathStep{key: k, index: -1})
		}
		rv, ch, err := w.walk(val, child)
		if w.collect {
			w.path = w.path[:len(w.path)-1]
		}
		if err != nil {
			if id.ptr != 0 {
				w.leave(id)
			}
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
	for k, val := range m {
		pc, pplural, isPair := pairNameString(m, k)
		child := mapFieldCtx(ctx, k, isSecret, false, pc, pplural, isPair)
		for _, f := range pairNames(k) {
			if child.header == "" {
				child.header = headerLine(m[f])
			}
		}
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
	}
	return ""
}

func mapFieldCtx(ctx walkCtx, k string, isSecret, isSecretList bool, pc class, pplural, isPair bool) walkCtx {
	child := walkCtx{depth: ctx.depth + 1, header: headerLine(k)}
	if ctx.secretData || (isSecret && (k == "data" || k == "stringData")) {
		child.secretData = true
		return child
	}
	if ctx.directHide && eqFold(k, "value") {
		// "password": {"value": "…", "type": "string"}
		child.directHide, child.directNoNum, child.directRule = true, ctx.directNoNum, ctx.directRule
		child.pluralStrong = ctx.pluralStrong
		return child
	}
	if isPair && pc < classSecret {
		child.weak = pc
	} else if isPair {
		child.directHide = true
		child.directNoNum = pplural
		child.directRule = "named-value"
		child.strong = pc == classStrong
		child.pluralStrong = ctx.pluralStrong || (pc == classStrong && pplural)
	} else {
		c, plural := classifyAny(k)
		switch {
		case c == classReference:
			child.pluralStrong = false
		case c == classStrong:
			child.directHide = true
			child.strong = true
			child.directNoNum = plural
			child.directRule = "named-value"
			child.pluralStrong = ctx.pluralStrong || plural
		case c.likely():
			child.directHide = true
			child.directNoNum = plural
			child.directRule = "named-value"
			child.pluralStrong = ctx.pluralStrong
		default:
			child.weak = c
			child.pluralStrong = ctx.pluralStrong
		}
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
	hideNextFlag := ctx.flagHidesFirst
	arguments := anyCommandArguments(ctx.command, s)
	for i, elem := range s {
		elemCtx := ctx.element(elem)
		if arguments != nil {
			elemCtx.hide = arguments[len(ctx.command)+i]
		}
		str, ok := elem.(string)
		if hideNextFlag {
			hideNextFlag = false
			if ok && (len(str) == 0 || str[0] != '-') {
				elemCtx.directHide = true
				if elemCtx.directRule == "" {
					elemCtx.directRule = "named-value"
				}
			} else if ok && len(str) > 1 && str[0] == '-' && flagHidesNext(str) {
				hideNextFlag = true
			}
		} else if ok && len(str) > 1 && str[0] == '-' && flagHidesNext(str) {
			hideNextFlag = true
		}
		if w.collect {
			w.path = append(w.path, pathStep{index: i})
		}
		rv, ch, err := w.walk(elem, elemCtx)
		if w.collect {
			w.path = w.path[:len(w.path)-1]
		}
		if err != nil {
			if id.ptr != 0 {
				w.leave(id)
			}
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
	hideNextFlag := ctx.flagHidesFirst
	arguments := stringCommandArguments(ctx.command, s)
	for i, elem := range s {
		elemCtx := ctx.element(elem)
		if arguments != nil {
			elemCtx.hide = arguments[len(ctx.command)+i]
		}
		if hideNextFlag {
			hideNextFlag = false
			if len(elem) == 0 || elem[0] != '-' {
				elemCtx.directHide = true
				if elemCtx.directRule == "" {
					elemCtx.directRule = "named-value"
				}
			} else if len(elem) > 1 && flagHidesNext(elem) {
				hideNextFlag = true
			}
		} else if len(elem) > 1 && elem[0] == '-' && flagHidesNext(elem) {
			hideNextFlag = true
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
			if id.ptr != 0 {
				w.leave(id)
			}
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
		depth:        ctx.depth + 1,
		secretData:   ctx.secretData,
		inSecretList: ctx.inSecretList,
		pluralStrong: ctx.pluralStrong && !isContainer(elem),
		strong:       ctx.strong,
	}
	if !isMap(elem) || ctx.strong {
		e.directHide, e.directNoNum, e.directRule = ctx.directHide, ctx.directNoNum, ctx.directRule
		if !isMap(elem) && ctx.strong {
			// A number in a list under a strong secret name is a value, not a count.
			e.directNoNum = false
		}
		e.header = ctx.header
	}
	return e
}

func isKnownCommand(arg string) bool {
	if arg == "" || arg[0] == '-' {
		return false
	}
	first := arg[strings.LastIndexByte(arg, '/')+1:]
	if first == "curl" {
		return true
	}
	return slices.ContainsFunc(commands, func(c command) bool { return c.name == first })
}

func knownCommandList(v any) []string {
	switch v := v.(type) {
	case []string:
		if len(v) > 0 && isKnownCommand(v[0]) {
			return v
		}
	case []any:
		if len(v) > 0 {
			if first, ok := v[0].(string); ok && isKnownCommand(first) {
				return anyStrings(v)
			}
		}
	}
	return nil
}

func lastString(v any) string {
	switch v := v.(type) {
	case []string:
		if len(v) > 0 {
			return v[len(v)-1]
		}
	case []any:
		if len(v) > 0 {
			s, _ := v[len(v)-1].(string)
			return s
		}
	}
	return ""
}

func anyStrings(s []any) []string {
	list := make([]string, len(s))
	for i := range s {
		list[i], _ = s[i].(string)
	}
	return list
}

func anyCommandArguments(cmd []string, s []any) map[int][]Finding {
	if len(s) == 0 {
		return nil
	}
	if len(cmd) == 0 {
		if len(s) < 2 {
			return nil
		}
		first, ok := s[0].(string)
		if !ok || !isKnownCommand(first) {
			return nil
		}
		return commandArguments(anyStrings(s))
	}
	if !slices.ContainsFunc(s, func(e any) bool { _, ok := e.(string); return ok }) {
		return nil
	}
	all := make([]string, len(cmd)+len(s))
	copy(all, cmd)
	for i, e := range s {
		all[len(cmd)+i], _ = e.(string)
	}
	return commandArguments(all)
}

func stringCommandArguments(cmd, s []string) map[int][]Finding {
	if len(s) == 0 {
		return nil
	}
	if len(cmd) == 0 {
		if len(s) < 2 || !isKnownCommand(s[0]) {
			return nil
		}
		return commandArguments(s)
	}
	all := make([]string, len(cmd)+len(s))
	copy(all, cmd)
	copy(all[len(cmd):], s)
	return commandArguments(all)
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
	return ok && k == "Secret" && isV1API(m)
}

func isK8sSecretList(m map[string]any) bool {
	k, ok := m["kind"].(string)
	return ok && k == "SecretList" && isV1API(m)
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
		c = classStrong
	}
	return c, plural
}

func pairNameAny(m map[string]any, valKey string) (c class, plural, ok bool) {
	for _, k := range pairNames(valKey) {
		if s, isStr := m[k].(string); isStr {
			if c, plural := classifyAny(s); c.maybe() {
				return c, plural, true
			}
		}
	}
	return classNone, false, false
}

func pairNameString(m map[string]string, valKey string) (c class, plural, ok bool) {
	for _, k := range pairNames(valKey) {
		if c, plural := classifyAny(m[k]); c.maybe() {
			return c, plural, true
		}
	}
	return classNone, false, false
}

func flagHidesNext(arg string) bool {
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
	return c.likely()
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
