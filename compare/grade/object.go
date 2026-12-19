package grade

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// ObjectResult is the per-case grading outcome for an object case.
type ObjectResult struct {
	Err             error
	Secrets         int
	Hidden          int
	Partly          int
	Shown           int
	Lost            int
	Harmless        int
	HarmlessKept    int
	HarmlessChanged int
	Keys            int
	KeysKept        int
	KeysLost        int
	ExtraKeys       int
	ExtraElements   int
	ElementsLost    int
	KindMismatch    int
	Misses          []string
}

// ObjectCounts holds the corpus counts of one object case.
type ObjectCounts struct {
	Secrets  int
	Harmless int
	Keys     int
}

// Failed reports whether any secret was left visible, partly visible, or lost,
// any container shape or harmless value changed, or an error occurred.
func (r ObjectResult) Failed() bool {
	return r.Err != nil || r.Partly > 0 || r.Shown > 0 || r.Lost > 0 ||
		r.HarmlessChanged > 0 || r.KeysLost > 0 || r.ExtraKeys > 0 ||
		r.ExtraElements > 0 || r.ElementsLost > 0 || r.KindMismatch > 0
}

// DecodeJSON decodes raw JSON into Go values using json.Number for exact numbers.
func DecodeJSON(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("trailing data after JSON value")
	}
	return v, nil
}

// CountObject counts the secrets, harmless values, and keys of an object case
// using the same decomposition as GradeObject.
func CountObject(inputJSON, wantJSON json.RawMessage) (ObjectCounts, error) {
	inVal, err := DecodeJSON(inputJSON)
	if err != nil {
		return ObjectCounts{}, fmt.Errorf("decode input: %w", err)
	}
	wantVal, err := DecodeJSON(wantJSON)
	if err != nil {
		return ObjectCounts{}, fmt.Errorf("decode want: %w", err)
	}
	var c ObjectCounts
	countObjectValue(inVal, wantVal, &c)
	return c, nil
}

func countObjectValue(inVal, wantVal any, c *ObjectCounts) {
	switch w := wantVal.(type) {
	case map[string]any:
		inMap, _ := inVal.(map[string]any)
		for k, v := range w {
			c.Keys++
			countObjectValue(inMap[k], v, c)
		}
	case []any:
		inSlice, _ := inVal.([]any)
		for i, v := range w {
			var iv any
			if i < len(inSlice) {
				iv = inSlice[i]
			}
			countObjectValue(iv, v, c)
		}
	default:
		if valuesEqual(inVal, wantVal) {
			c.Harmless++
			return
		}
		inStr, inIsStr := inVal.(string)
		wantStr, wantIsStr := wantVal.(string)
		if inIsStr && wantIsStr {
			if in, want, ok := embedded(inStr, wantStr); ok {
				countObjectValue(in, want, c)
				return
			}
			if spans := markerDiffSpans(inStr, wantStr); len(spans) > 0 {
				c.Secrets += len(spans)
				return
			}
		}
		c.Secrets++
	}
}

type objSecretStatus uint8

const (
	objSecretHidden objSecretStatus = iota
	objSecretPartly
	objSecretShown
	objSecretLost
)

type trackedSecret struct {
	path   string
	value  string
	status objSecretStatus
}

type changedSegment struct {
	got  string
	orig string // non-empty for a partially-modified unmarked segment
}

type objectGrader struct {
	res     ObjectResult
	secrets []trackedSecret
	extras  []string
	changed []changedSegment
}

// GradeObject compares got against inputJSON and wantJSON by JSON path.
// Values that differ between input and want must be hidden; all other values
// must stay equal, container kinds and list lengths must match, and no extra
// map keys are allowed.
func GradeObject(inputJSON, wantJSON json.RawMessage, got any, err error) ObjectResult {
	if err != nil {
		return ObjectResult{Err: err}
	}
	inVal, derr := DecodeJSON(inputJSON)
	if derr != nil {
		return ObjectResult{Err: fmt.Errorf("decode input: %w", derr)}
	}
	wantVal, derr := DecodeJSON(wantJSON)
	if derr != nil {
		return ObjectResult{Err: fmt.Errorf("decode want: %w", derr)}
	}
	var g objectGrader
	g.walk("$", inVal, wantVal, got)
	return g.finish()
}

func (g *objectGrader) finish() ObjectResult {
	for i := range g.secrets {
		s := &g.secrets[i]
		if s.status != objSecretShown && s.value != "" {
			if secretInExtras(s.value, g.extras) {
				s.status = objSecretShown
				g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: secret shown in extra element or key", s.path))
			} else if secretInChanged(s.value, g.changed) {
				s.status = objSecretShown
				g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: secret shown in another field", s.path))
			}
		}
		g.res.Secrets++
		switch s.status {
		case objSecretHidden:
			g.res.Hidden++
		case objSecretPartly:
			g.res.Partly++
		case objSecretShown:
			g.res.Shown++
		case objSecretLost:
			g.res.Lost++
		}
	}
	return g.res
}

func secretInExtras(secret string, extras []string) bool {
	for _, ex := range extras {
		if len(secret) >= 4 {
			if strings.Contains(ex, secret) {
				return true
			}
		} else if ex == secret {
			return true
		}
	}
	return false
}

func secretInChanged(secret string, changed []changedSegment) bool {
	for _, ch := range changed {
		if len(secret) >= 4 {
			if ch.orig == "" {
				if strings.Contains(ch.got, secret) {
					return true
				}
			} else if strings.Count(ch.got, secret) > strings.Count(ch.orig, secret) {
				return true
			}
		} else if ch.got == secret && ch.orig != secret {
			return true
		}
	}
	return false
}

func (g *objectGrader) collectChanged(v any) {
	var texts []string
	collectExtraTexts(v, &texts)
	for _, t := range texts {
		g.changed = append(g.changed, changedSegment{got: t})
	}
}

func collectExtraTexts(v any, out *[]string) {
	if v == nil {
		return
	}
	if m, ok := toStringMap(v); ok {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if k != "" {
				*out = append(*out, k)
			}
			collectExtraTexts(m[k], out)
		}
		return
	}
	if s, ok := toAnySlice(v); ok {
		for _, elem := range s {
			collectExtraTexts(elem, out)
		}
		return
	}
	if str := scalarString(v); str != "" {
		*out = append(*out, str)
	}
}

func (g *objectGrader) walk(path string, inVal, wantVal, gotVal any) {
	switch w := wantVal.(type) {
	case map[string]any:
		inMap, _ := inVal.(map[string]any)
		gotMap, ok := toStringMap(gotVal)
		keys := make([]string, 0, len(w))
		for k := range w {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if !ok {
			g.res.KindMismatch++
			g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: container kind mismatch (want object)", path))
			collectExtraTexts(gotVal, &g.extras)
			for _, k := range keys {
				g.res.Keys++
				g.res.KeysLost++
				g.countMissingLeaves(path+"."+k, inMap[k], w[k])
			}
			return
		}
		for _, k := range keys {
			g.res.Keys++
			childPath := path + "." + k
			gv, exists := gotMap[k]
			if !exists {
				g.res.KeysLost++
				g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: key lost", childPath))
				g.countMissingLeaves(childPath, inMap[k], w[k])
				continue
			}
			g.res.KeysKept++
			g.walk(childPath, inMap[k], w[k], gv)
		}
		extraKeys := make([]string, 0)
		for k := range gotMap {
			if _, exists := w[k]; !exists {
				extraKeys = append(extraKeys, k)
			}
		}
		slices.Sort(extraKeys)
		for _, k := range extraKeys {
			g.res.ExtraKeys++
			g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s.%s: extra key", path, k))
			if k != "" {
				g.extras = append(g.extras, k)
			}
			collectExtraTexts(gotMap[k], &g.extras)
		}

	case []any:
		inSlice, _ := inVal.([]any)
		gotSlice, ok := toAnySlice(gotVal)
		if !ok {
			g.res.KindMismatch++
			g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: container kind mismatch (want list)", path))
			collectExtraTexts(gotVal, &g.extras)
			for i := range w {
				var iv any
				if i < len(inSlice) {
					iv = inSlice[i]
				}
				g.res.ElementsLost++
				g.countMissingLeaves(fmt.Sprintf("%s[%d]", path, i), iv, w[i])
			}
			return
		}
		for i := range w {
			childPath := fmt.Sprintf("%s[%d]", path, i)
			var iv any
			if i < len(inSlice) {
				iv = inSlice[i]
			}
			if i >= len(gotSlice) {
				g.res.ElementsLost++
				g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: element lost", childPath))
				g.countMissingLeaves(childPath, iv, w[i])
				continue
			}
			g.walk(childPath, iv, w[i], gotSlice[i])
		}
		for i := len(w); i < len(gotSlice); i++ {
			g.res.ExtraElements++
			g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s[%d]: extra element", path, i))
			collectExtraTexts(gotSlice[i], &g.extras)
		}

	default:
		g.gradeLeaf(path, inVal, wantVal, gotVal)
	}
}

func (g *objectGrader) countMissingLeaves(path string, inVal, wantVal any) {
	switch w := wantVal.(type) {
	case map[string]any:
		inMap, _ := inVal.(map[string]any)
		keys := make([]string, 0, len(w))
		for k := range w {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			g.res.Keys++
			g.res.KeysLost++
			g.countMissingLeaves(path+"."+k, inMap[k], w[k])
		}
	case []any:
		inSlice, _ := inVal.([]any)
		for i, v := range w {
			var iv any
			if i < len(inSlice) {
				iv = inSlice[i]
			}
			g.res.ElementsLost++
			g.countMissingLeaves(fmt.Sprintf("%s[%d]", path, i), iv, v)
		}
	default:
		if valuesEqual(inVal, wantVal) {
			g.res.Harmless++
			g.res.HarmlessChanged++
			g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: harmless value missing", path))
			return
		}
		inStr, inIsStr := inVal.(string)
		wantStr, wantIsStr := wantVal.(string)
		if inIsStr && wantIsStr {
			if in, want, ok := embedded(inStr, wantStr); ok {
				g.countMissingLeaves(path, in, want)
				return
			}
			if spans := markerDiffSpans(inStr, wantStr); len(spans) > 0 {
				for _, sp := range spans {
					g.secrets = append(g.secrets, trackedSecret{
						path:   path,
						value:  inStr[sp.Start:sp.End],
						status: objSecretLost,
					})
					g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: secret lost", path))
				}
				return
			}
		}
		g.secrets = append(g.secrets, trackedSecret{
			path:   path,
			value:  scalarString(inVal),
			status: objSecretLost,
		})
		g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: secret lost", path))
	}
}

func (g *objectGrader) gradeLeaf(path string, inVal, wantVal, gotVal any) {
	_, gotIsMap := toStringMap(gotVal)
	_, gotIsSlice := toAnySlice(gotVal)
	if gotIsMap || gotIsSlice {
		g.res.KindMismatch++
		g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: container kind mismatch (want scalar)", path))
	}

	if valuesEqual(inVal, wantVal) {
		g.res.Harmless++
		if valuesEqual(wantVal, gotVal) {
			g.res.HarmlessKept++
		} else {
			g.res.HarmlessChanged++
			g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: harmless value changed", path))
			g.collectChanged(gotVal)
		}
		return
	}

	// Value differs between input and want: it holds a secret to hide.
	inStr, inIsStr := inVal.(string)
	wantStr, wantIsStr := wantVal.(string)
	if inIsStr && wantIsStr {
		if in, want, ok := embedded(inStr, wantStr); ok {
			gotStr, okStr := gotVal.(string)
			var got any
			if okStr {
				var derr error
				got, derr = DecodeJSON(json.RawMessage(gotStr))
				if derr != nil && gotStr != "" {
					g.extras = append(g.extras, gotStr)
				}
			} else {
				collectExtraTexts(gotVal, &g.extras)
			}
			g.walk(path, in, want, got)
			return
		}
		if spans := markerDiffSpans(inStr, wantStr); len(spans) > 0 {
			gotStr, ok := gotVal.(string)
			var tr TextResult
			if ok {
				var segs []changedSegment
				tr, segs = gradeTextWithChanged(inStr, spans, gotStr)
				g.changed = append(g.changed, segs...)
			} else {
				g.collectChanged(gotVal)
				tr = GradeText(inStr, spans, text(gotVal), nil)
			}
			for _, sg := range tr.Secrets {
				secVal := inStr[sg.Span.Start:sg.Span.End]
				switch sg.Status {
				case StatusHidden:
					g.secrets = append(g.secrets, trackedSecret{path: path, value: secVal, status: objSecretHidden})
				case StatusPartly:
					g.secrets = append(g.secrets, trackedSecret{path: path, value: secVal, status: objSecretPartly})
					g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: secret partly shown", path))
				case StatusShown:
					g.secrets = append(g.secrets, trackedSecret{path: path, value: secVal, status: objSecretShown})
					g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: secret shown", path))
				}
			}
			return
		}
	}

	inText := scalarString(inVal)
	if valuesEqual(inVal, gotVal) {
		g.secrets = append(g.secrets, trackedSecret{path: path, value: inText, status: objSecretShown})
		g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: secret shown", path))
		return
	}
	g.collectChanged(gotVal)
	gotText, gotIsStr := gotVal.(string)
	if !gotIsStr {
		gotText = text(gotVal) // a list or an object in its place
	}
	if inText != "" {
		switch classifySecret(inText, gotText) {
		case StatusHidden:
			g.secrets = append(g.secrets, trackedSecret{path: path, value: inText, status: objSecretHidden})
		case StatusPartly:
			g.secrets = append(g.secrets, trackedSecret{path: path, value: inText, status: objSecretPartly})
			g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: secret partly shown", path))
		case StatusShown:
			g.secrets = append(g.secrets, trackedSecret{path: path, value: inText, status: objSecretShown})
			g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: secret shown", path))
		}
		return
	}
	g.secrets = append(g.secrets, trackedSecret{path: path, value: inText, status: objSecretHidden})
}

func markerDiffSpans(inStr, wantStr string) []Span {
	spans := normalizeSpans(inStr, spansFromMarkerDiff(inStr, wantStr))
	if len(spans) == 0 || (len(spans) == 1 && spans[0].Start == 0 && spans[0].End == len(inStr)) {
		return nil
	}
	return spans
}

// embedded decodes two strings that both hold a JSON object or list.
func embedded(in, want string) (inVal, wantVal any, ok bool) {
	if strings.IndexAny(in, "{[") != 0 || strings.IndexAny(want, "{[") != 0 {
		return nil, nil, false
	}
	inVal, err := DecodeJSON(json.RawMessage(in))
	if err != nil {
		return nil, nil, false
	}
	wantVal, err = DecodeJSON(json.RawMessage(want))
	return inVal, wantVal, err == nil
}

// text is v as JSON, or nothing for null.
func text(v any) string {
	if v == nil {
		return ""
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil {
		return ""
	}
	return b.String()
}

// spansFromMarkerDiff recovers secret byte spans in inStr when wantStr replaced
// them with a fixed marker ([REDACTED] or ***).
func spansFromMarkerDiff(inStr, wantStr string) []Span {
	marker := "[REDACTED]"
	if !strings.Contains(wantStr, marker) {
		if strings.Contains(wantStr, "***") {
			marker = "***"
		} else {
			return nil
		}
	}
	parts := strings.Split(wantStr, marker)
	if len(parts) < 2 {
		return nil
	}
	if !strings.HasPrefix(inStr, parts[0]) || !strings.HasSuffix(inStr, parts[len(parts)-1]) {
		return nil
	}
	var spans []Span
	pos := len(parts[0])
	endLimit := len(inStr) - len(parts[len(parts)-1])
	for i := 1; i < len(parts)-1; i++ {
		if parts[i] == "" {
			return nil
		}
		idx := strings.Index(inStr[pos:endLimit], parts[i])
		if idx < 0 {
			return nil
		}
		spans = append(spans, Span{Start: pos, End: pos + idx})
		pos = pos + idx + len(parts[i])
	}
	if endLimit < pos {
		return nil
	}
	spans = append(spans, Span{Start: pos, End: endLimit})
	return spans
}

func toStringMap(v any) (map[string]any, bool) {
	if v == nil {
		return nil, false
	}
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[string]string:
		out := make(map[string]any, len(m))
		for k, val := range m {
			out[k] = val
		}
		return out, true
	default:
		return nil, false
	}
}

func toAnySlice(v any) ([]any, bool) {
	if v == nil {
		return nil, false
	}
	switch s := v.(type) {
	case []any:
		return s, true
	case []string:
		out := make([]any, len(s))
		for i, val := range s {
			out[i] = val
		}
		return out, true
	case []map[string]any:
		out := make([]any, len(s))
		for i, val := range s {
			out[i] = val
		}
		return out, true
	default:
		return nil, false
	}
}

func scalarString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

func valuesEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	ad, okA := toDecimal(a)
	bd, okB := toDecimal(b)
	if okA || okB {
		return okA && okB && ad.equal(bd)
	}
	return reflect.DeepEqual(a, b)
}

type decimal struct {
	zero   bool
	neg    bool
	digits string
	exp    *big.Int
}

func (d decimal) equal(o decimal) bool {
	if d.zero || o.zero {
		return d.zero && o.zero
	}
	return d.neg == o.neg && d.digits == o.digits && d.exp.Cmp(o.exp) == 0
}

func toDecimal(v any) (decimal, bool) {
	switch x := v.(type) {
	case json.Number:
		return parseDecimal(x.String())
	case int:
		return parseDecimal(strconv.FormatInt(int64(x), 10))
	case int8:
		return parseDecimal(strconv.FormatInt(int64(x), 10))
	case int16:
		return parseDecimal(strconv.FormatInt(int64(x), 10))
	case int32:
		return parseDecimal(strconv.FormatInt(int64(x), 10))
	case int64:
		return parseDecimal(strconv.FormatInt(x, 10))
	case uint:
		return parseDecimal(strconv.FormatUint(uint64(x), 10))
	case uint8:
		return parseDecimal(strconv.FormatUint(uint64(x), 10))
	case uint16:
		return parseDecimal(strconv.FormatUint(uint64(x), 10))
	case uint32:
		return parseDecimal(strconv.FormatUint(uint64(x), 10))
	case uint64:
		return parseDecimal(strconv.FormatUint(x, 10))
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return decimal{}, false
		}
		return parseDecimal(strconv.FormatFloat(x, 'g', -1, 64))
	case float32:
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return decimal{}, false
		}
		return parseDecimal(strconv.FormatFloat(f, 'g', -1, 32))
	default:
		return decimal{}, false
	}
}

func parseDecimal(s string) (decimal, bool) {
	if s == "" {
		return decimal{}, false
	}
	neg := false
	if s[0] == '-' {
		neg = true
		s = s[1:]
	} else if s[0] == '+' {
		s = s[1:]
	}
	if s == "" {
		return decimal{}, false
	}

	mant, expPart, hasExp := strings.Cut(s, "e")
	if !hasExp {
		mant, expPart, hasExp = strings.Cut(s, "E")
	}
	exp := new(big.Int)
	if hasExp {
		if expPart == "" {
			return decimal{}, false
		}
		expDigits := expPart
		if expDigits[0] == '+' || expDigits[0] == '-' {
			expDigits = expDigits[1:]
		}
		if expDigits == "" || !allDigits(expDigits) {
			return decimal{}, false
		}
		if _, ok := exp.SetString(expPart, 10); !ok {
			return decimal{}, false
		}
	}

	intPart, fracPart, hasDot := strings.Cut(mant, ".")
	if hasDot {
		if strings.ContainsRune(fracPart, '.') {
			return decimal{}, false
		}
		if (intPart == "" && fracPart == "") || !allDigits(intPart) || !allDigits(fracPart) {
			return decimal{}, false
		}
	} else if intPart == "" || !allDigits(intPart) {
		return decimal{}, false
	}

	digits := intPart + fracPart
	if len(fracPart) > 0 {
		exp.Sub(exp, big.NewInt(int64(len(fracPart))))
	}
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return decimal{zero: true}, true
	}
	trimmed := strings.TrimRight(digits, "0")
	if n := len(digits) - len(trimmed); n > 0 {
		exp.Add(exp, big.NewInt(int64(n)))
	}
	return decimal{neg: neg, digits: trimmed, exp: exp}, true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
