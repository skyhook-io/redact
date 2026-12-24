package engine

import "strings"

const customField = "custom-field"

// The index already compared the whole anchor. Check both ends so "pin"
// doesn't match "pin_count". Explicit names don't need the guesses about
// value strength used by matchNamedValue.
func matchField(line string, at, size int, out []Finding, quotes *quoteCursor) ([]Finding, int) {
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
		out, resume, _ := pairValues(line, val, n, false, out)
		return out, resume
	}
	start, i := n.outer()
	i = skipHSpace(line, i)
	if op := assignOpLen(line, i); op != 0 {
		val := skipHSpace(line, i+op)
		out, after := assignedValue(line, val, n, out, false)
		// A Terraform plan prints both the old and the new value.
		i = skipHSpace(line, after)
		if strings.HasPrefix(line[i:], "->") {
			return assignedValue(line, skipHSpace(line, i+2), n, out, true)
		}
		return out, after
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
	// Unquoted headers may follow a log prefix or appear inside a
	// quoted command or message. Keep the enclosing string intact.
	if !whole && n.quote == 0 && line[val] != '[' {
		q := val + countBackslashesForward(line, val)
		if q < len(line) && line[q] != '"' && line[q] != '\'' {
			line = line[:quotes.headerEnd(line, start)]
			whole = true
		}
	}
	return configuredValue(line, val, n, whole, out)
}

// Header names contain no quotes. The index encounters their anchors in
// order, so all configured fields on one line can share a single walk
// through the quoted spans, independent of the detector resume offsets.
type quoteCursor struct{ next, end int }

func (c *quoteCursor) headerEnd(line string, at int) int {
	for c.next < at {
		i := c.next
		q := line[i]
		if q != '"' && q != '\'' || q == '\'' && i > 0 && isWord(line[i-1]) && isWord(line[i+1]) {
			c.next++
			continue
		}
		c.end, c.next = scanQuoted(line, i+1, q, backslashes(line, i))
	}
	if at < c.end {
		return c.end
	}
	return len(line)
}

// A change record can carry adjacent oldValue and newValue fields.
// Return the scanner's resume offset and whether a trailing comma can
// introduce the other value on the next line.
func pairValues(line string, at int, n name, whole bool, out []Finding) ([]Finding, int, bool) {
	out, after := configuredValue(line, at, n, whole, out)
	// The scanner can resume inside a container. A sibling, however,
	// must follow the closing bracket.
	end := after
	if at < len(line) && (line[at] == '[' || line[at] == '{') {
		limit := min(len(line), at+maxHarmlessLen)
		if stop := containerEnd(line[:limit], at); stop < limit {
			end = stop
		}
	}
	if i := skipHSpace(line, end); i < len(line) && line[i] == ',' {
		i = skipHSpace(line, i+1)
		if i == len(line) {
			return out, after, true
		}
		if val, ok := valueField(line, i); ok {
			// Resume offsets are per field. Revisit the first container
			// only when it repeats this name. In that case bound the
			// sibling list scan since the index can see it again.
			size := n.end - n.start
			for j := after; size > 0 && j+size <= end; j++ {
				if strings.EqualFold(line[j:j+size], line[n.start:n.end]) {
					n.unsure = true
					out, _ = configuredValue(line, val, n, whole, out)
					return out, j, false
				}
			}
			// Otherwise advance past the second value, avoiding repeated
			// scans of the same tail for names inside a long scalar list.
			out, after = configuredValue(line, val, n, whole, out)
		}
	}
	return out, after, false
}

func assignedValue(line string, at int, n name, out []Finding, afterArrow bool) ([]Finding, int) {
	if at >= len(line) {
		return out, at
	}
	if line[at] == '{' || line[at] == '[' && !strings.HasPrefix(line[at:], Marker) {
		// Include an attached suffix, as in {SSHA}abc.
		stop := scanUnquoted(line, containerEnd(line, at))
		return append(out, Finding{Start: at, End: stop}), stop
	}
	// Terraform uses these literal annotations instead of a value.
	for _, placeholder := range []string{"(known after apply)", "(sensitive value)"} {
		if strings.HasPrefix(line[at:], placeholder) {
			end := at + len(placeholder)
			stop := scanUnquoted(line, end)
			if stop == end {
				return out, end
			}
			return append(out, Finding{Start: at, End: stop}), stop
		}
	}
	if strings.HasPrefix(line[at:], "null") && (at+4 == len(line) || isSpace(line[at+4])) &&
		(afterArrow || strings.HasPrefix(line[skipHSpace(line, at+4):], "->")) {
		return out, at + 4
	}
	return fieldScalar(line, at, n, false, out)
}

// containerEnd skips a bracketed value, including nested and quoted delimiters.
func containerEnd(line string, at int) int {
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
				return i + 1
			}
		}
	}
	return len(line)
}

// Direct fields, name/value pairs and their continuation lines use the
// same rules for scalar arrays and objects with a nested value field.
func configuredValue(line string, at int, n name, whole bool, out []Finding) ([]Finding, int) {
	if at >= len(line) {
		return out, at
	}
	// Stay at the wrapper's own level. A value inside a metadata
	// object is unrelated, and a quoted label can itself contain braces.
	limit := min(len(line), at+maxHarmlessLen)
	for line[at] == '{' && n.quote != 0 {
		if isBlank(line[at+1:]) {
			return append(out, Finding{Start: at, End: at, opens: opensValue}), at + 1
		}
		v, ok := wrappedValue(line, at, limit)
		if !ok {
			return out, at + 1
		}
		at = v
	}
	if line[at] == '[' && !strings.HasPrefix(line[at:], Marker) {
		if isBlank(line[at+1:]) {
			return append(out, Finding{Start: at, End: at, opens: opensHeaders}), at + 1
		}
		f := formAssign
		if n.quote != 0 {
			f = formField
		}
		n.explicit = true
		return hideList(line, at, f, n, out, at+1)
	}
	return fieldScalar(line, at, n, whole, out)
}

func wrappedValue(line string, at, limit int) (int, bool) {
	for i := at + 1; i < limit; {
		switch line[i] {
		case '}':
			return 0, false
		case '{', '[':
			i = containerEnd(line[:limit], i)
		case '"', '\\':
			key, after, ok := quoted(line[:limit], i)
			if !ok {
				i++
				continue
			}
			if eqFold(line[key.start:key.end], "value") {
				if v, ok := valueField(line, i); ok {
					return v, true
				}
			}
			i = after
		default:
			i++
		}
	}
	return 0, false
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
			if line[f.Start:f.End] == Marker {
				f.End = f.Start
			}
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
	pairCol int // original pair indentation + 1 while inside a container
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
	if p.pairCol > 0 && at < p.pairCol {
		// Return to the change record after its list or wrapper ends.
		if at+1 == p.pairCol && (line[at] == ']' || line[at] == '}') && strings.TrimSpace(line[at+1:]) == "," {
			*p = pendingField{kind: opensPair, col: at, left: 1}
		} else {
			*p = pendingField{}
		}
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
	if kind == opensPair {
		var more bool
		out, _, more = pairValues(line, at, n, true, out)
		if more {
			p.kind = opensPair
			p.left = 1
		}
	} else {
		out, _ = configuredValue(line, at, n, true, out)
	}
	for i := count; i < len(out); i++ {
		f := &out[i]
		if f.opens != opensNothing {
			pairCol := p.pairCol
			if pairCol == 0 && kind == opensPair && !p.wrapper && (f.opens == opensHeaders || f.opens == opensValue) {
				pairCol = p.col + 1
			}
			p.start(line, f.opens, f.Start)
			p.pairCol = pairCol
			if f.Start == f.End {
				return out[:i]
			}
			f.opens = opensNothing
		}
		f.Rule = customField
		f.Start += offset
		f.End += offset
	}
	return out
}
