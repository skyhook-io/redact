package engine

import "strings"

const customField = "custom-field"

// The index already compared the whole anchor. Check both ends so "pin"
// doesn't match "pin_count". Explicit names don't need the guesses about
// value strength used by matchNamedValue.
func fieldMatcher(size int) func(string, int, int, []Finding) ([]Finding, int) {
	return func(line string, _, at int, out []Finding) ([]Finding, int) {
		end := at + size
		before := at
		for before > 0 && at-before < 2 && line[before-1] == '-' {
			before--
		}
		if end < len(line) && isNameByte(line[end]) {
			return out, at + 1
		}
		if before > 0 && (line[before-1] == '.' || line[before-1] == '-' || !startsAt(line, before)) {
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
		if op := assignOpLen(line, i); op != 0 {
			val := skipHSpace(line, i+op)
			if val < len(line) && (line[val] == '{' || line[val] == '[' && !strings.HasPrefix(line[val:], Marker)) {
				stop := assignmentEnd(line, val)
				return append(out, Finding{Start: val, End: stop}), stop
			}
			return fieldScalar(line, val, n, false, out)
		}
		if i == len(line) || line[i] != ':' || isColonExcluded(line, i) {
			return out, end
		}
		val := skipHSpace(line, i+1)
		whole := startsLine(line, start)
		if val == len(line) || whole && isComment(line, val) {
			if whole {
				out = append(out, Finding{Start: end, End: end, opens: opensValue})
			}
			return out, end
		}
		if line[val] == '[' && !strings.HasPrefix(line[val:], Marker) {
			if isBlank(line[val+1:]) {
				return append(out, Finding{Start: end, End: end, opens: opensHeaders}), end
			}
			f := formAssign
			if n.quote != 0 {
				f = formField
			}
			n.explicit = true
			return hideList(line, val, f, n, out, end)
		}
		if line[val] == '{' && n.quote != 0 {
			// A JSON wrapper such as {"pin":{"type":"string","value":"..."}}.
			fields := line[:min(len(line), val+maxHarmlessLen)]
			for j := skipHSpace(fields, val+1); j < len(fields) && fields[j] != '}'; j++ {
				if fields[j] == '"' && strings.HasPrefix(fields[j:], `"value"`) {
					if v, ok := valueField(line, j); ok {
						return fieldScalar(line, v, n, false, out)
					}
				}
			}
			if whole && isBlank(line[val+1:]) {
				return append(out, Finding{Start: end, End: end, opens: opensValue}), end
			}
			return out, end
		}
		// Unquoted headers may follow a log prefix or appear inside a
		// quoted command or message. Keep the enclosing string intact.
		if !whole && n.quote == 0 {
			q := val + countBackslashesForward(line, val)
			if q < len(line) && line[q] != '"' && line[q] != '\'' {
				from := max(0, start-4096)
				if j := strings.LastIndexAny(line[from:start], "\"'"); j >= 0 {
					open := from + j
					stop, _ := scanQuoted(line, val, line[open], backslashes(line, open))
					line = line[:stop]
				}
				whole = true
			}
		}
		return fieldScalar(line, val, n, whole, out)
	}
}

// assignmentEnd consumes a bracketed assignment including spaces, quoted
// delimiters and an attached suffix such as the one in {SSHA}abc.
func assignmentEnd(line string, at int) int {
	depth := 0
	for i := at; i < len(line); i++ {
		switch line[i] {
		case '"', '\'':
			_, after := scanQuoted(line, i+1, line[i], backslashes(line, i))
			i = after - 1
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return scanUnquoted(line, i+1)
			}
		}
	}
	return len(line)
}

// fieldScalar sees a single value, never an arbitrary subtree. A standalone
// YAML key or HTTP header can have an unquoted value containing spaces.
func fieldScalar(line string, at int, n name, whole bool, out []Finding) ([]Finding, int) {
	if at >= len(line) {
		return out, at
	}
	if whole && isBlockScalar(line[skipYAMLProperty(line, at):]) {
		return append(out, Finding{Start: at, End: at, opens: opensText}), at
	}
	f := Finding{Start: at, Rule: customField}
	after := at
	k := countBackslashesForward(line, at)
	if q := at + k; q < len(line) && (line[q] == '"' || line[q] == '\'') {
		if n.quote == 0 && closesMessage(line, q, k) {
			return out, q + 1
		}
		f.Start = q + 1
		f.End, after = scanQuoted(line, f.Start, line[q], k)
		if whole && after == f.End && after == len(line) && k == 0 {
			f.opens = opensQuoted
			return append(out, f), after
		}
	} else {
		if whole && n.quote == 0 {
			// A header may contain a literal '#' and additional words.
			f.End = len(strings.TrimRight(line, " \t\r"))
		} else {
			f.End = scanUnquoted(line, at)
			if n.quote == 0 && (line[at] == '{' || line[at] == '[' && !strings.HasPrefix(line[at:], Marker)) {
				f.End = at
				for f.End < len(line) && !isSpace(line[f.End]) {
					f.End++
				}
			}
		}
		after = f.End
		if n.quote != 0 {
			// A quoted YAML key can still have an unquoted multiword value.
			if next := skipHSpace(line, f.End); whole && next > f.End && next < len(line) && !isJSONDelim(line[next]) {
				f.End = len(strings.TrimRight(line, " \t\r"))
				after = f.End
			}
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
	kind    opens
	col     int
	left    int
	quote   byte
	itemCol int
	wrapper bool
}

func (p *pendingField) start(line string, kind opens, at int) {
	_, col, _ := manifestField(line)
	if kind == opensPair && col < len(line) && line[col] == '{' {
		col = skipHSpace(line, col+1)
	}
	*p = pendingField{kind: kind, col: col, left: 4}
	if kind == opensQuoted {
		p.quote = line[at-1]
	}
}

func (p *pendingField) next(raw string, offset int, out []Finding) []Finding {
	line := raw[:trimEOL(raw)]
	at := lineStart(line)
	if at == len(line) {
		return out
	}
	if p.kind == opensQuoted {
		if at <= p.col {
			p.kind = opensNothing
			return out
		}
		end, after := scanQuoted(line, at, p.quote, 0)
		if after > end {
			p.kind = opensNothing
		}
		if end > at && line[at:end] != Marker {
			out = append(out, Finding{Start: offset + at, End: offset + end, Rule: customField})
		}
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
			if p.left--; p.left > 0 && key != "" && key != "}" && (p.wrapper || !eqFold(key, "name") && !eqFold(key, "key")) {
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
	case opensHeaders:
		if at <= p.col {
			return out
		}
		p.kind = opensHeaders
		if p.itemCol == 0 {
			p.itemCol = at
		}
		// Only scalar array elements at the first indentation level.
		if at != p.itemCol || strings.ContainsRune("{}[]", rune(line[at])) {
			return out
		}
		n.quote = '"'
	case opensValue, opensItem:
		if at >= p.col && strings.HasPrefix(line[at:], "- ") {
			p.kind = opensItem
			at = skipHSpace(line, at+1)
			if key, _, _ := manifestField(line); key != "" || at < len(line) && line[at] == '{' {
				return out
			}
		} else if at <= p.col || kind == opensItem {
			return out
		} else if key, _, _ := manifestField(line); key != "" {
			// A wrapped field can carry metadata before value.
			p.kind = opensPair
			p.wrapper = true
			p.col = at
			return p.next(raw, offset, out)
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
		if f.opens == opensQuoted {
			p.quote = line[f.Start-1]
		}
		if f.Start == f.End {
			return out[:count]
		}
		f.opens = opensNothing
	}
	f.Start += offset
	f.End += offset
	return out
}
