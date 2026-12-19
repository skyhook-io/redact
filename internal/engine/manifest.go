package engine

import "strings"

// A Kubernetes Secret written out as YAML or JSON. Its keys can have any name,
// so every value under data and stringData is hidden. kubectl sorts the fields,
// which puts data before kind.

func manifestDetectors() []detector {
	return []detector{{
		id:      "kubernetes-secret",
		anchors: []string{"kind"},
		match:   matchManifest,
	}}
}

// matchManifest finds kind: Secret. On a line of its own it opens a block, as
// the fields are on other lines. Otherwise the line holds the whole object.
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
	rest, list, ok := isSecret(line, skipHSpace(line, i+1))
	if !ok || n.quote == 0 && !startsLine(line, start) {
		return out, n.end
	}
	tail := strings.TrimLeft(line[rest:], ", \t\r")
	if startsLine(line, start) && (tail == "" || tail[0] == '#') {
		if list {
			return out, n.end
		}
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

// hideSecrets hides the data of the Secrets in a line of JSON, with k
// backslashes before each quote.
func hideSecrets(line string, k int, out []Finding) []Finding {
	// The objects around the current position, with where the keys of their data
	// end.
	type object struct {
		secret, list bool
		data         [2]int
	}
	var objects []object
	lists := 0 // how many of them are a SecretList, whose items have no kind
	hide := func(o object) {
		if o.list {
			lists--
		}
		for _, i := range o.data {
			if (o.secret || lists > 0) && i > 0 {
				out = hideMembers(line, i, k, out)
			}
		}
	}
	seen := false
	for i := strings.IndexByte(line, '{'); i >= 0 && i < len(line); i++ {
		switch c := line[i]; {
		case c == '{':
			objects = append(objects, object{})
		case c == '}' && len(objects) > 0:
			hide(objects[len(objects)-1])
			objects = objects[:len(objects)-1]
		case c == '"' && backslashes(line, i) == k:
			end, after := scanQuoted(line, i+1, '"', k)
			key := line[i+1 : end]
			i = after - 1
			if len(objects) == 0 || key != "kind" && key != "data" && key != "stringData" {
				continue
			}
			colon := skipHSpace(line, after)
			if colon == len(line) || line[colon] != ':' {
				continue
			}
			switch o := &objects[len(objects)-1]; key {
			case "kind":
				_, list, ok := isSecret(line, skipHSpace(line, colon+1))
				if list && ok && !o.list {
					o.list = true
					lists++
				}
				o.secret = ok && !list
				seen = seen || ok
			case "data":
				o.data[0] = end
			default:
				o.data[1] = end
			}
		}
	}
	for i := len(objects) - 1; i >= 0; i-- { // cut off
		hide(objects[i])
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
	if s := line[v.start:v.end]; s == "" || s == Marker || len(s) <= maxHarmlessLen && isTemplate(s) {
		return out
	}
	return append(out, Finding{Rule: "kubernetes-secret", Start: v.start, End: v.end})
}

// maxManifest is how far above kind: Secret its data is looked for. Kubernetes
// allows 1 MiB, which base64 makes a third longer.
const maxManifest = 2 << 20

// holdsFields reports whether a field called apiVersion below key, a field of
// the object, can be anything but the start of another object.
func holdsFields(key string) bool { return key == "data" || key == "stringData" || key == "metadata" }

// manifest reads the lines of a Kubernetes Secret one by one.
type manifest struct {
	// indent is the column of its fields.
	indent int
	inData bool
	// key is the column of the last key under data, or -1. Lines further to the
	// right belong to its value. shown says that the value's marker is written.
	key   int
	shown bool
}

// next looks at one line, given with its line break. It returns what to hide,
// whether the line still belongs to the object, and whether it is data.
func (m *manifest) next(line string) (f Finding, inside, data bool) {
	content := line[:trimEOL(line)]
	col := skipHSpace(content, 0)
	if col == len(content) {
		return f, true, m.inData
	}
	if content[col] == '#' && !(m.inData && m.key >= 0 && col > m.key) {
		return f, true, false
	}
	if col < m.indent {
		return f, false, false
	}
	if col == m.indent {
		if key, _, _ := manifestField(content); key == "" {
			return f, false, false // ---, or something after the object
		}
	}
	key, end := fieldName(content, col)
	i := skipHSpace(content, end)
	if i < len(content) && content[i] == ':' {
		i = skipHSpace(content, i+1)
	} else {
		i = len(content)
	}
	if col == m.indent {
		m.inData = key == "data" || key == "stringData"
		m.key = -1
		if !m.inData || i == len(content) || content[i] != '{' {
			return f, true, false
		}
		// All on this line: {"a": "…", "b": "…"} in JSON, {a: …, b: …} in YAML.
		if content[end-1] == '"' {
			var buf [4]Finding
			if fs := hideMembers(content, end-1, 0, buf[:0]); len(fs) > 0 {
				f = Finding{Rule: "kubernetes-secret", Start: fs[0].Start, End: fs[len(fs)-1].End}
			}
			return f, true, true
		}
		v, _ := fieldValue(content, i)
		if last := strings.LastIndexByte(content[:v.end], '}'); last > i && !isBlank(content[i+1:last]) {
			return Finding{Rule: "kubernetes-secret", Start: i + 1, End: last}, true, true
		}
		return f, true, i+1 < v.end
	}
	if !m.inData {
		return f, true, false
	}
	if m.key >= 0 && col > m.key {
		if m.shown {
			return Finding{Rule: "kubernetes-secret", End: len(line), hasWith: true}, true, true
		}
		m.shown = true
		return Finding{Rule: "kubernetes-secret", Start: col, End: len(content)}, true, true
	}
	m.key, m.shown = col, false
	if i == len(content) || isBlockScalar(content[i:]) {
		return f, true, true
	}
	v, _ := fieldValue(content, i)
	var buf [1]Finding
	if fs := hideData(content, v, buf[:0]); len(fs) > 0 {
		f = fs[0]
		m.shown = true
	}
	return f, true, true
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
// kind: Secret, which starts at end.
func (m manifest) above(text string, end int, out []Finding) []Finding {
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
		if f, _, _ := m.next(text[start:eol]); f.End > f.Start {
			f.Start, f.End = f.Start+start, f.End+start
			out = append(out, f)
		}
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
