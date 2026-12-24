package engine

import "strings"

const customField = "custom-field"

// The index already compared the whole anchor. Check both ends so "pin"
// doesn't match "pin_count". Explicit names don't need the guesses about
// value strength used by matchNamedValue.
func fieldMatcher(size int) func(string, int, int, []Finding) ([]Finding, int) {
	return func(line string, _, at int, out []Finding) ([]Finding, int) {
		end := at + size
		if at > 0 && isNameByte(line[at-1]) || end < len(line) && isNameByte(line[end]) {
			return out, at + 1
		}
		n := name{start: at, end: end}
		n.readQuote(line)
		if val, ok := n.pairValue(line); ok {
			if val == len(line) {
				return append(out, Finding{Start: end, End: end, opens: opensPair}), end
			}
			return fieldScalar(line, val, n, false, out)
		}
		start, i := n.outer()
		i = skipHSpace(line, i)
		if i >= len(line) || line[i] != ':' && line[i] != '=' || strings.HasPrefix(line[i:], "==") {
			return out, end
		}
		colon := line[i] == ':'
		val := skipHSpace(line, i+1)
		whole := colon && startsLine(line, start)
		if val == len(line) || whole && isComment(line, val) {
			if whole {
				out = append(out, Finding{Start: end, End: end, opens: opensValue})
			}
			return out, end
		}
		return fieldScalar(line, val, n, whole, out)
	}
}

// fieldScalar sees a single value, never an arbitrary subtree. A standalone
// YAML key or HTTP header can have an unquoted value containing spaces.
func fieldScalar(line string, at int, n name, whole bool, out []Finding) ([]Finding, int) {
	if whole && isBlockScalar(line[at:]) {
		return append(out, Finding{Start: at, End: at, opens: opensText}), at
	}
	if at >= len(line) || line[at] == '{' || line[at] == '[' && !strings.HasPrefix(line[at:], Marker) {
		return out, at
	}
	f := Finding{Start: at, Rule: customField}
	after := at
	k := countBackslashesForward(line, at)
	if q := at + k; q < len(line) && (line[q] == '"' || line[q] == '\'') {
		f.Start = q + 1
		f.End, after = scanQuoted(line, f.Start, line[q], k)
	} else {
		if whole && n.quote == 0 {
			// A header may contain a literal '#' and additional words.
			f.End = len(strings.TrimRight(line, " \t\r"))
		} else {
			f.End = scanUnquoted(line, at)
		}
		after = f.End
		if n.quote != 0 {
			v := line[at:f.End]
			if v == "true" || v == "false" || v == "null" {
				return out, after
			}
			if isJSONNumber(v) {
				f.hasWith = true
				f.with = quotedMarker(n.quote, n.escape)
			}
		}
	}
	if f.Start < f.End && line[f.Start:f.End] != Marker {
		out = append(out, f)
	}
	return out, after
}

// pendingField has its own lifetime. Opening a custom YAML value must never
// displace an ongoing built-in detector (a Secret manifest or a PEM block).
type pendingField struct {
	kind opens
	col  int
	left int
}

func (p *pendingField) start(line string, kind opens) {
	_, col, _ := manifestField(line)
	*p = pendingField{kind: kind, col: col, left: 4}
}

func (p *pendingField) next(raw string, offset int, out []Finding) []Finding {
	line := raw[:trimEOL(raw)]
	at := lineStart(line)
	if at == len(line) {
		return out
	}
	if p.kind == opensText {
		if at > p.col {
			if line[at:] != Marker {
				out = append(out, Finding{Start: offset + at, End: offset + len(line), Rule: customField})
			}
			return out
		}
	} else if line[at] == '#' {
		return out
	}
	kind := p.kind
	p.kind = opensNothing
	var n name
	switch kind {
	case opensPair:
		if at != p.col {
			return out
		}
		val, ok := valueField(line, at)
		if !ok && val == 0 {
			key, _, _ := manifestField(line)
			if p.left--; p.left > 0 && key != "" && !eqFold(key, "name") && !eqFold(key, "key") && key != "}" {
				p.kind = opensPair
			}
			return out
		}
		if val == len(line) {
			p.kind = opensValue
			return out
		}
		if line[at] == '"' {
			n.quote = '"'
		}
		at = val
	case opensValue:
		if at <= p.col {
			return out
		}
	default:
		return out
	}
	count := len(out)
	out, _ = fieldScalar(line, at, n, true, out)
	if len(out) == count {
		return out
	}
	f := &out[count]
	if f.opens != opensNothing {
		p.kind = f.opens
		return out[:count]
	}
	f.Start += offset
	f.End += offset
	return out
}
