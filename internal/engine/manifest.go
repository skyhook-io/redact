package engine

import "strings"

// A Kubernetes Secret or SecretList written out as YAML or JSON. Its keys can
// have any name, so every value under data and stringData is hidden. kubectl
// sorts the fields, which puts data and items before kind.

func manifestDetectors() []detector {
	return []detector{{
		id:      "kubernetes-secret",
		anchors: []string{"kind"},
		match:   matchManifest,
	}}
}

// matchManifest finds kind: Secret or kind: SecretList. On a line of its own
// it opens a block, as the fields are on other lines. Otherwise the line holds
// the whole object.
func matchManifest(line string, from, at int, out []Finding) ([]Finding, int) {
	n := name{start: at, end: at + len("kind")}
	if at > 0 && isNameByte(line[at-1]) {
		return out, n.end
	}
	n.readQuote(line)
	start, i := n.outer()
	i = skipHSpace(line, i)
	if i == len(line) || line[i] != ':' {
		return out, n.end
	}
	rest, _, ok := isSecret(line, skipHSpace(line, i+1))
	if !ok || n.quote == 0 && !startsLine(line, start) {
		return out, n.end
	}
	tail := strings.TrimLeft(line[rest:], ", \t\r")
	if startsLine(line, start) && (tail == "" || tail[0] == '#') {
		return append(out, Finding{Start: start, End: start, opens: opensManifest}), len(line)
	}
	return hideSecrets(line, n.escape, out), len(line)
}

// isSecret reports whether the value at i is Secret or SecretList, and returns
// the position after it.
func isSecret(line string, i int) (after int, list, ok bool) {
	k := countBackslashesForward(line, i)
	inQuotes := i+k < len(line) && (line[i+k] == '"' || line[i+k] == '\'')
	if inQuotes {
		i += k + 1
	}
	if !strings.HasPrefix(line[i:], "Secret") {
		return i, false, false
	}
	i += len("Secret")
	if list = strings.HasPrefix(line[i:], "List"); list {
		i += len("List")
	}
	if inQuotes {
		if i+k >= len(line) || line[i+k] != '"' && line[i+k] != '\'' {
			return i, false, false
		}
		i += k + 1
	}
	next := skipHSpace(line, i)
	return i, list, next == len(line) || strings.IndexByte(",}\r", line[next]) >= 0 || line[next] == '#' && next > i
}

// hideSecrets hides the data of the Secrets and SecretLists in a line of JSON,
// with k backslashes before each quote.
func hideSecrets(line string, k int, out []Finding) []Finding {
	type frameKind uint8
	const (
		frameObject frameKind = iota
		frameArray
		frameItems // the '[' value of an object's "items" field
	)
	type frame struct {
		kind         frameKind
		secret, list bool
		isItem       bool // direct object entry inside parent's "items" array
		data         [2]int
		pendingStart int
	}
	var stackBuf [16]frame
	stack := stackBuf[:0]
	var pendingBuf [16]int
	pending := pendingBuf[:0]

	closeObject := func(o frame) {
		if o.list {
			for _, pos := range pending[o.pendingStart:] {
				out = hideMembers(line, pos, k, out)
			}
		}
		pending = pending[:o.pendingStart]
		if o.secret {
			for _, pos := range o.data {
				if pos > 0 {
					out = hideMembers(line, pos, k, out)
				}
			}
		} else if o.isItem {
			for _, pos := range o.data {
				if pos > 0 {
					pending = append(pending, pos)
				}
			}
		}
	}

	seen := false
	for i := strings.IndexByte(line, '{'); i >= 0 && i < len(line); i++ {
		switch c := line[i]; {
		case c == '{':
			isItem := len(stack) > 0 && stack[len(stack)-1].kind == frameItems
			stack = append(stack, frame{kind: frameObject, isItem: isItem, pendingStart: len(pending)})
		case c == '}':
			if len(stack) > 0 && stack[len(stack)-1].kind == frameObject {
				closeObject(stack[len(stack)-1])
				stack = stack[:len(stack)-1]
			}
		case c == '[':
			stack = append(stack, frame{kind: frameArray})
		case c == ']':
			if len(stack) > 0 && stack[len(stack)-1].kind != frameObject {
				stack = stack[:len(stack)-1]
			}
		case c == '"' && backslashes(line, i) == k:
			end, after := scanQuoted(line, i+1, '"', k)
			key := line[i+1 : end]
			i = after - 1
			if len(stack) == 0 || stack[len(stack)-1].kind != frameObject ||
				key != "kind" && key != "data" && key != "stringData" && key != "items" {
				continue
			}
			colon := skipHSpace(line, after)
			if colon == len(line) || line[colon] != ':' {
				continue
			}
			switch o := &stack[len(stack)-1]; key {
			case "kind":
				_, list, ok := isSecret(line, skipHSpace(line, colon+1))
				if list && ok {
					o.list = true
				}
				o.secret = ok && !list
				seen = seen || ok
			case "items":
				if val := skipHSpace(line, colon+1); val < len(line) && line[val] == '[' {
					stack = append(stack, frame{kind: frameItems})
					i = val
				}
			case "data":
				o.data[0] = end
			default:
				o.data[1] = end
			}
		}
	}
	for i := len(stack) - 1; i >= 0; i-- { // cut off
		if stack[i].kind == frameObject {
			closeObject(stack[i])
		}
	}
	if !seen {
		// A quote before the object misleads. Take all data there is.
		for _, key := range []string{`"data`, `"stringData`} {
			for i := 0; ; {
				j := strings.Index(line[i:], key)
				if j < 0 {
					break
				}
				i += j + len(key)
				out = hideMembers(line, i, k, out)
			}
		}
	}
	return out
}

// span is a part of a line.
type span struct{ start, end int }

// fieldValue returns the value that starts at i, without its quotes, and the
// position after it. A value without quotes ends with the line or at a comment.
func fieldValue(line string, i int) (v span, after int) {
	if i >= len(line) {
		return span{i, i}, i
	}
	k := countBackslashesForward(line, i)
	if q := i + k; q < len(line) && (line[q] == '"' || line[q] == '\'') {
		end, after := scanQuoted(line, q+1, line[q], k)
		return span{q + 1, end}, after
	}
	end := len(line)
	if j := strings.Index(line[i:], " #"); j >= 0 {
		end = i + j
	}
	for end > i && isSpace(line[end-1]) {
		end--
	}
	return span{i, end}, end
}

// hideMembers hides the string values of the JSON object whose key ends at i,
// in a document with k backslashes before each quote.
func hideMembers(line string, i, k int, out []Finding) []Finding {
	quote := func() bool { // reads an opening quote
		i = skipHSpace(line, i)
		if countBackslashesForward(line, i) != k || i+k >= len(line) || line[i+k] != '"' {
			return false
		}
		i += k + 1
		return true
	}
	char := func(c byte) bool {
		i = skipHSpace(line, i)
		if i >= len(line) || line[i] != c {
			return false
		}
		i++
		return true
	}
	if !quote() || !char(':') || !char('{') {
		return out
	}
	for quote() {
		_, i = scanQuoted(line, i, '"', k)
		if !char(':') {
			return out
		}
		if quote() {
			start := i
			end, after := scanQuoted(line, i, '"', k)
			i = after
			out = hideData(line, span{start, end}, out)
		} else {
			for i < len(line) && isAlnum(line[i]) { // null
				i++
			}
		}
		if !char(',') {
			return out
		}
	}
	return out
}

func hideData(line string, v span, out []Finding) []Finding {
	return hideDataAt(line, v, 0, out)
}

func hideDataAt(line string, v span, offset int, out []Finding) []Finding {
	if s := line[v.start:v.end]; s == "" || s == Marker || len(s) <= maxHarmlessLen && isTemplate(s) {
		return out
	}
	return append(out, Finding{Rule: "kubernetes-secret", Start: offset + v.start, End: offset + v.end})
}

func isJSONNull(s string, i int) bool {
	if !strings.HasPrefix(s[i:], "null") {
		return false
	}
	j := i + len("null")
	return j == len(s) || isSpace(s[j]) || s[j] == ',' || s[j] == '}'
}

func isYAMLNull(s string) bool {
	return s == "~" || s == "null" || s == "Null" || s == "NULL"
}

// maxManifest is how far above kind: Secret its data is looked for. Kubernetes
// allows 1 MiB, which base64 makes a third longer.
const maxManifest = 2 << 20

// holdsFields reports whether a field called apiVersion below key, a field of
// the object, can be anything but the start of another object.
func holdsFields(key string) bool {
	return key == "data" || key == "stringData" || key == "metadata" || key == "items"
}

// manifest reads the lines of a Kubernetes Secret or SecretList one by one.
type manifest struct {
	// indent is the column of the object's fields.
	indent int
	list   bool // SecretList: hide data and stringData of entries in items
	// For SecretList: whether we are under items, the column of each item's
	// YAML dash or JSON opening brace (-1 until seen), and the column of the
	// current item's fields (-1 until seen).
	inItems    bool
	itemMark   int
	itemIndent int

	inData bool
	// key is the column of the last key under data, or -1. Lines further to the
	// right belong to its value. shown says that the value's marker is written.
	key   int
	shown bool

	skipAbove bool
}

func startManifest(line string, at int) manifest {
	_, end := fieldName(line, at)
	i := skipHSpace(line, end)
	list := false
	if i < len(line) && line[i] == ':' {
		_, list, _ = isSecret(line, skipHSpace(line, i+1))
	}
	return manifest{
		indent:     at,
		list:       list,
		itemMark:   -1,
		itemIndent: -1,
		key:        -1,
	}
}

func isYAMLItem(content string, col int) bool {
	return strings.HasPrefix(content[col:], "- ") || strings.TrimRight(content[col:], " \t") == "-"
}

func afterColon(content string, end int) int {
	i := skipHSpace(content, end)
	if i < len(content) && content[i] == ':' {
		return skipHSpace(content, i+1)
	}
	return len(content)
}

// next looks at one line, given with its line break, starting at offset in the
// full text. It appends findings to out and returns whether the line still
// belongs to the object and whether it was handled as data.
func (m *manifest) next(line string, offset int, out []Finding) ([]Finding, bool, bool) {
	content := line[:trimEOL(line)]
	col := skipHSpace(content, 0)
	if col == len(content) {
		return out, true, m.inData
	}
	if content[col] == '#' && !(m.inData && m.key >= 0 && col > m.key) {
		return out, true, false
	}
	if col < m.indent {
		return out, false, false
	}
	if col == m.indent && !(m.list && m.inItems && isYAMLItem(content, col)) {
		if key, _, _ := manifestField(content); key == "" {
			return out, false, false // ---, or something after the object
		}
		if !m.list {
			out, data := m.dataField(content, col, offset, out)
			return out, true, data
		}
		key, end := fieldName(content, col)
		m.inData, m.key, m.shown = false, -1, false
		m.inItems = key == "items"
		m.itemMark, m.itemIndent = -1, -1
		if m.inItems {
			if i := afterColon(content, end); i < len(content) && content[i] == '[' && strings.IndexByte(content[i:], '{') >= 0 {
				var closed bool
				out, closed = hideInlineItems(content, i, offset, out)
				if closed {
					m.inItems = false
				}
				return out, true, true
			}
		}
		return out, true, false
	}
	if m.list {
		if !m.inItems {
			return out, true, false
		}
		if isYAMLItem(content, col) && (m.itemMark < 0 || col == m.itemMark) {
			m.itemMark = col
			m.inData, m.key, m.shown = false, -1, false
			fieldCol := skipHSpace(content, col+1)
			if fieldCol == len(content) {
				m.itemIndent = -1
				return out, true, false
			}
			m.itemIndent = fieldCol
			out, data := m.dataField(content, fieldCol, offset, out)
			return out, true, data
		}
		if m.itemMark < 0 && content[col] == '[' {
			return out, true, false
		}
		if content[col] == ']' && (m.itemMark < 0 || col <= m.itemMark) {
			m.inItems, m.inData, m.itemIndent, m.key = false, false, -1, -1
			return out, true, false
		}
		if content[col] == '{' && (m.itemMark < 0 || col == m.itemMark) {
			m.itemMark = col
			m.inData, m.key, m.shown = false, -1, false
			m.itemIndent = -1
			if skipHSpace(content, col+1) < len(content) {
				out, _ = hideInlineItems(content, col, offset, out)
				return out, true, true
			}
			return out, true, false
		}
		if content[col] == '}' && col == m.itemMark {
			m.inData, m.itemIndent, m.key, m.shown = false, -1, -1, false
			return out, true, false
		}
		if m.itemIndent < 0 {
			m.itemIndent = col
		}
		if col < m.itemIndent {
			m.inData, m.key, m.shown = false, -1, false
			return out, true, false
		}
		if col == m.itemIndent {
			out, data := m.dataField(content, col, offset, out)
			return out, true, data
		}
	}
	if !m.inData {
		return out, true, false
	}
	return m.dataLine(line, content, col, offset, out), true, true
}

// dataField handles a field at the object's (or SecretList item's) field column.
func (m *manifest) dataField(content string, col, offset int, out []Finding) ([]Finding, bool) {
	key, end := fieldName(content, col)
	m.inData = key == "data" || key == "stringData"
	m.key, m.shown = -1, false
	if !m.inData {
		return out, false
	}
	i := afterColon(content, end)
	if i == len(content) || content[i] != '{' {
		return out, false
	}
	// Try JSON object syntax first: {"a": "…", "b": "…"} (or empty {} / open {).
	out, ok, closed := hideJSONMembers(content, i+1, offset, out, true)
	if ok {
		if closed {
			m.inData = false
		}
		return out, closed || skipHSpace(content, i+1) < len(content)
	}
	// YAML inline map: data: {foo: …, bar: …} or "data": {foo: …, bar: …}.
	v, _ := fieldValue(content, i)
	if last := strings.LastIndexByte(content[:v.end], '}'); last > i {
		m.inData = false
		inner := content[i+1 : last]
		if !isBlank(inner) && strings.TrimSpace(inner) != Marker {
			out = append(out, Finding{Rule: "kubernetes-secret", Start: offset + i + 1, End: offset + last})
		}
		return out, true
	}
	return out, i+1 < v.end
}

// dataLine handles one line inside data or stringData.
func (m *manifest) dataLine(line, content string, col, offset int, out []Finding) []Finding {
	if m.key >= 0 && col > m.key {
		if m.shown {
			return append(out, Finding{Rule: "kubernetes-secret", Start: offset, End: offset + len(line), hasWith: true})
		}
		m.shown = true
		return append(out, Finding{Rule: "kubernetes-secret", Start: offset + col, End: offset + len(content)})
	}
	if content[col] == '}' {
		m.inData, m.key, m.shown = false, -1, false
		return out
	}
	m.key, m.shown = col, false
	if content[col] == '"' {
		if out2, ok, closed := hideJSONMembers(content, col, offset, out, false); ok {
			if closed {
				m.inData, m.key = false, -1
			} else {
				m.shown = true
			}
			return out2
		}
	}
	_, end := fieldName(content, col)
	i := afterColon(content, end)
	if i == len(content) || isBlockScalar(content[i:]) {
		return out
	}
	v, _ := fieldValue(content, i)
	if content[i] != '"' && content[i] != '\'' && isYAMLNull(content[v.start:v.end]) {
		return out
	}
	n := len(out)
	out = hideDataAt(content, v, offset, out)
	if len(out) > n {
		m.shown = true
	}
	return out
}

// hideJSONMembers hides the string values of JSON "key": value pairs starting
// at content[start:]. When inBrace is true, content[start:] immediately follows
// '{', so an empty object or open brace is valid. It reports whether
// content[start:] parsed as JSON members and whether '}' closed the object.
func hideJSONMembers(content string, start, offset int, out []Finding, inBrace bool) ([]Finding, bool, bool) {
	i := skipHSpace(content, start)
	if i == len(content) || i > start && content[i] == '#' {
		return out, inBrace, false
	}
	if content[i] == '}' {
		if !inBrace {
			return out, false, false
		}
		rest := strings.TrimLeft(content[i+1:], ", \t\r")
		if rest == "" || rest[0] == '#' {
			return out, true, true
		}
		return out, false, false
	}
	orig := len(out)
	for {
		if i >= len(content) || content[i] != '"' {
			return out[:orig], false, false
		}
		_, after := scanQuoted(content, i+1, '"', 0)
		if after == len(content) {
			return out[:orig], false, false
		}
		i = skipHSpace(content, after)
		if i >= len(content) || content[i] != ':' {
			return out[:orig], false, false
		}
		i = skipHSpace(content, i+1)
		if i < len(content) && content[i] == '"' {
			valStart := i + 1
			valEnd, valAfter := scanQuoted(content, valStart, '"', 0)
			if valAfter == valEnd {
				return out[:orig], false, false
			}
			out = hideDataAt(content, span{valStart, valEnd}, offset, out)
			i = valAfter
		} else if isJSONNull(content, i) {
			i += len("null")
		} else {
			return out[:orig], false, false
		}
		beforeSpace := i
		i = skipHSpace(content, i)
		if i == len(content) || i > beforeSpace && content[i] == '#' {
			return out, true, false
		}
		if content[i] == '}' {
			rest := strings.TrimLeft(content[i+1:], ", \t\r")
			if rest == "" || rest[0] == '#' {
				return out, true, true
			}
			return out[:orig], false, false
		}
		if content[i] != ',' {
			return out[:orig], false, false
		}
		beforeSpace = i + 1
		i = skipHSpace(content, beforeSpace)
		if i == len(content) || i > beforeSpace && content[i] == '#' {
			return out, true, false
		}
		if content[i] == '}' {
			rest := strings.TrimLeft(content[i+1:], ", \t\r")
			if rest == "" || rest[0] == '#' {
				return out, true, true
			}
			return out[:orig], false, false
		}
	}
}

// hideInlineItems hides depth-1 data and stringData of JSON item object(s)
// starting at line[start], which is '{' for one item or '[' for an array of
// items. It reports whether the starting bracket closed on this line.
func hideInlineItems(line string, start, offset int, out []Finding) ([]Finding, bool) {
	itemDepth := 1
	if line[start] == '[' {
		itemDepth = 2
	}
	depth := 0
	for i := start; i < len(line); i++ {
		switch line[i] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return out, true
			}
		case '"':
			end, after := scanQuoted(line, i+1, '"', 0)
			key := line[i+1 : end]
			i = after - 1
			if depth != itemDepth || key != "data" && key != "stringData" {
				continue
			}
			colon := skipHSpace(line, after)
			if colon == len(line) || line[colon] != ':' {
				continue
			}
			n := len(out)
			out = hideMembers(line, end, 0, out)
			for j := n; j < len(out); j++ {
				out[j].Start += offset
				out[j].End += offset
			}
		}
	}
	return out, false
}

// fieldName returns the field at i, without its quotes, and where it ends.
func fieldName(line string, i int) (string, int) {
	if i < len(line) && (line[i] == '"' || line[i] == '\'') {
		end, after := scanQuoted(line, i+1, line[i], 0)
		return line[i+1 : end], after
	}
	end := i
	for end < len(line) && isNameByte(line[end]) {
		end++
	}
	return line[i:end], end
}

// above hides the data between the line with apiVersion and the one with
// kind: Secret or kind: SecretList, which starts at end.
func (m manifest) above(text string, end int, out []Finding) []Finding {
	if m.skipAbove {
		return out
	}
	start := end
	nested := false // an apiVersion further to the right was seen
	for {
		if start == 0 {
			return out
		}
		start = strings.LastIndexByte(text[:start-1], '\n') + 1
		key, col, blank := manifestField(text[start:])
		if end-start > maxManifest || !blank && (col < m.indent || col == m.indent && (key == "kind" || key == "")) {
			return out
		}
		if blank {
			continue
		}
		if col > m.indent {
			nested = nested || key == "apiVersion"
			continue
		}
		if nested && !holdsFields(key) {
			return out
		}
		nested = false
		if key == "apiVersion" {
			break
		}
	}
	for start = lineEnd(text, start); start < end; {
		eol := lineEnd(text, start)
		out, _, _ = m.next(text[start:eol], start, out)
		start = eol
	}
	return out
}

// manifestField returns the name of the field on the first line of text and its
// column, which is after the dash of a list. The name is a bracket if the line
// only closes a field, and empty if it is no part of an object.
func manifestField(text string) (key string, col int, blank bool) {
	line := text[:lineEnd(text, 0)]
	line = line[:trimEOL(line)]
	col = skipHSpace(line, 0)
	for strings.HasPrefix(line[col:], "- ") {
		col = skipHSpace(line, col+2)
	}
	if col == len(line) || line[col] == '#' {
		return "", col, true
	}
	if strings.IndexByte("]}", line[col]) >= 0 {
		return line[col : col+1], col, false
	}
	key, i := fieldName(line, col)
	if i = skipHSpace(line, i); i == len(line) || line[i] != ':' {
		key = ""
	}
	return key, col, false
}
