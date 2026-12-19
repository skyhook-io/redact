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
	UnmarkedBytes   int
	UnmarkedKept    int
	Keys            int
	KeysKept        int
	KeysLost        int
	ExtraKeys       int
	ExtraElements   int
	ElementsLost    int
	KindMismatch    int
	Misses          []string
}

// TextLost returns the fraction of unmarked bytes in partly-secret strings
// that did not survive in order.
func (r ObjectResult) TextLost() float64 {
	if r.UnmarkedBytes == 0 {
		return 0
	}
	return float64(r.UnmarkedBytes-r.UnmarkedKept) / float64(r.UnmarkedBytes)
}

// ObjectCounts holds the corpus counts of one object case.
type ObjectCounts struct {
	Secrets  int
	Harmless int
	Keys     int
}

// Failed reports whether any secret was left visible, partly visible, or lost,
// any container shape, harmless value, or surrounding text in a partly-secret
// string changed, or an error occurred.
func (r ObjectResult) Failed() bool {
	return r.Err != nil || r.Partly > 0 || r.Shown > 0 || r.Lost > 0 ||
		r.HarmlessChanged > 0 || r.UnmarkedKept < r.UnmarkedBytes ||
		r.KeysLost > 0 || r.ExtraKeys > 0 ||
		r.ExtraElements > 0 || r.ElementsLost > 0 || r.KindMismatch > 0
}

// DecodeJSON decodes raw JSON into Go values using json.Number for exact
// numbers, refusing duplicate keys in JSON objects.
func DecodeJSON(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := decodeJSONValue(dec)
	if err != nil {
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

func decodeJSONValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := make(map[string]any)
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, ok := ktok.(string)
				if !ok {
					return nil, fmt.Errorf("expected object key, got %T", ktok)
				}
				if _, dup := m[k]; dup {
					return nil, fmt.Errorf("duplicate key %q in JSON object", k)
				}
				v, err := decodeJSONValue(dec)
				if err != nil {
					return nil, err
				}
				m[k] = v
			}
			end, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim('}') {
				return nil, fmt.Errorf("expected '}', got %v", end)
			}
			return m, nil
		case '[':
			s := make([]any, 0)
			for dec.More() {
				v, err := decodeJSONValue(dec)
				if err != nil {
					return nil, err
				}
				s = append(s, v)
			}
			end, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim(']') {
				return nil, fmt.Errorf("expected ']', got %v", end)
			}
			return s, nil
		default:
			return nil, fmt.Errorf("unexpected delimiter %q", t)
		}
	case nil, bool, string, json.Number:
		return t, nil
	default:
		return nil, fmt.Errorf("unexpected token %T", tok)
	}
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
		if secretInSegment(secret, changedSegment{got: ex}) {
			return true
		}
	}
	return false
}

func (g *objectGrader) collectChanged(v any, orig string) {
	var texts []string
	collectExtraTexts(v, &texts)
	if len(texts) == 1 {
		g.changed = append(g.changed, changedSegment{got: texts[0], orig: orig})
		return
	}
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
				g.res.UnmarkedBytes += unmarkedLen(inStr, spans)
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
	if got, ok := gotVal.(string); ok {
		gotVal = plainMarkers(scalarString(inVal), got)
	}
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
			g.collectChanged(gotVal, scalarString(inVal))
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
				g.collectChanged(gotVal, scalarString(inVal))
				tr = GradeText(inStr, spans, text(gotVal), nil)
			}
			g.res.UnmarkedBytes += tr.UnmarkedBytes
			if ok {
				g.res.UnmarkedKept += tr.UnmarkedKept
			}
			if !ok || tr.UnmarkedKept < tr.UnmarkedBytes {
				g.res.Misses = append(g.res.Misses, fmt.Sprintf("%s: harmless text lost", path))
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
	g.collectChanged(gotVal, inText)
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

func unmarkedLen(s string, spans []Span) int {
	n := len(s)
	for _, sp := range spans {
		n -= sp.End - sp.Start
	}
	return max(0, n)
}

type wantMarker struct {
	text   string
	isStar bool
}

func splitWantMarkers(wantStr string) (parts []string, markers []wantMarker) {
	start := 0
	for i := 0; i < len(wantStr); {
		if m, isStar, n := matchWantMarker(wantStr[i:]); n > 0 {
			parts = append(parts, wantStr[start:i])
			markers = append(markers, wantMarker{text: m, isStar: isStar})
			i += n
			start = i
			continue
		}
		i++
	}
	if len(markers) == 0 {
		return nil, nil
	}
	parts = append(parts, wantStr[start:])
	return parts, markers
}

func matchWantMarker(s string) (text string, isStar bool, length int) {
	if s[0] == '[' || s[0] == '<' {
		for _, m := range knownMarkers {
			if (m[0] == '[' || m[0] == '<') && strings.HasPrefix(s, m) {
				return m, false, len(m)
			}
		}
	}
	if strings.HasPrefix(s, "***") {
		n := 3
		for n < len(s) && s[n] == '*' {
			n++
		}
		return s[:n], true, n
	}
	return "", false, 0
}

// spansFromMarkerDiff recovers secret byte spans in inStr when wantStr replaced
// them with known markers ([REDACTED], [REDACTED JWT], ***, etc.). For ***
// following a kept token prefix (such as ghp_***), the span includes the prefix.
func spansFromMarkerDiff(inStr, wantStr string) []Span {
	parts, markers := splitWantMarkers(wantStr)
	if len(markers) == 0 {
		return nil
	}
	if !strings.HasPrefix(inStr, parts[0]) || !strings.HasSuffix(inStr, parts[len(parts)-1]) {
		return nil
	}
	raw := make([]Span, 0, len(markers))
	rawMarkers := make([]wantMarker, 0, len(markers))
	pos := len(parts[0])
	endLimit := len(inStr) - len(parts[len(parts)-1])
	if endLimit < pos {
		return nil
	}
	for i := 1; i < len(parts)-1; i++ {
		if parts[i] == "" {
			return nil
		}
		idx := strings.Index(inStr[pos:endLimit], parts[i])
		if idx < 0 {
			return nil
		}
		raw = append(raw, Span{Start: pos, End: pos + idx})
		rawMarkers = append(rawMarkers, markers[i-1])
		pos = pos + idx + len(parts[i])
	}
	raw = append(raw, Span{Start: pos, End: endLimit})
	rawMarkers = append(rawMarkers, markers[len(markers)-1])

	spans := make([]Span, 0, len(raw))
	prevEnd := 0
	for i, sp := range raw {
		if inStr[sp.Start:sp.End] == rawMarkers[i].text {
			prevEnd = sp.End
			continue
		}
		if rawMarkers[i].isStar {
			sp.Start = expandKeptTokenPrefix(inStr, prevEnd, sp.Start)
		}
		spans = append(spans, sp)
		prevEnd = sp.End
	}
	return spans
}

// expandKeptTokenPrefix walks back over a kept token prefix directly before
// "***" (such as "ghp_***" or "sk-ant-***") while stopping at separators.
func expandKeptTokenPrefix(s string, limit, start int) int {
	i := start
	for i > limit {
		c := s[i-1]
		if isTokenWordChar(c) {
			i--
			continue
		}
		if (c == '-' || c == '.') && i-1 > limit && isTokenWordChar(s[i-2]) {
			i--
			continue
		}
		break
	}
	return i
}

func isTokenWordChar(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') || c == '_'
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
