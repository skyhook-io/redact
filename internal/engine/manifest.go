package engine

import "strings"

// A Kubernetes Secret or SecretList written out as YAML or JSON. Its keys can
// have any name, so every value under data and stringData is hidden. kubectl
// sorts the fields, which puts data and items before kind.

const (
	dockerConfigJSON = ".dockerconfigjson"
	dockerCfg        = ".dockercfg"
)

func manifestDetectors() []detector {
	return []detector{
		{id: "kubernetes-secret", anchors: []string{"kind"}, match: matchManifest},
		{id: "docker-config", anchors: []string{dockerConfigJSON, dockerCfg}, match: matchRegistryData},
	}
}

// A patch can omit kind: Secret. Only recognize the two exact registry
// fields and an encoded payload, never arbitrary entries under data.
func registryField(key string) bool {
	return key == dockerConfigJSON || key == dockerCfg
}

func registryDataEnd(s string) int {
	// An absolute path in --from-file fits the alphabet, but the base64
	// encoding of a JSON document cannot start with a slash.
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "\\/") {
		return 0
	}
	run, end := scanBase64(s, 0)
	// Some JSON serializers escape the padding in a base64 value.
	body := strings.TrimRight(s[:end], "=")
	padding := end - len(body)
	if padding > 2 || strings.Contains(body, "=") || run.allLower() {
		return 0
	}
	for range 2 - padding {
		if end+6 > len(s) || !eqFold(s[end:end+6], "\\u003d") {
			break
		}
		end += 6
		run.n++
	}
	if run.n < 24 || !opaqueBoundary(s, end) {
		return 0
	}
	return end
}

func matchRegistryData(line string, from, at int, out []Finding) ([]Finding, int) {
	end := at + len(dockerCfg)
	if strings.HasPrefix(line[at:], dockerConfigJSON) {
		end = at + len(dockerConfigJSON)
	}
	if at > 0 && isNameByte(line[at-1]) && !(at == 1 && line[0] == '-') {
		return out, end
	}
	n := name{start: at, end: end}
	n.readQuote(line)
	_, i := n.outer()
	i = skipHSpace(line, i)
	if i == len(line) || line[i] != ':' && line[i] != '=' {
		return out, end
	}
	if line[i] == '=' {
		// kubectl --from-file=key=path or --from-file 'key=path'.
		before := strings.TrimRight(line[:at], "'\"")
		if strings.HasSuffix(before, "--from-file=") || strings.HasSuffix(strings.TrimRight(before, " \t"), "--from-file") {
			return out, end
		}
	}
	i = skipHSpace(line, i+1)
	var quote byte
	if q := i + countBackslashesForward(line, i); q < len(line) && (line[q] == '"' || line[q] == '\'') {
		quote = line[q]
		i = q + 1
	}
	size := registryDataEnd(line[i:])
	if size == 0 {
		return out, end
	}
	end = i + size
	if quote != 0 && end < len(line) {
		// Require the whole quoted value. A log can end before the closing quote.
		q := end + countBackslashesForward(line, end)
		if q == len(line) || line[q] != quote {
			return out, end
		}
	}
	return append(out, Finding{Start: i, End: end}), end
}

// matchManifest finds kind: Secret or kind: SecretList. On a line of its own
// it opens a block, as the fields are on other lines. Otherwise the line holds
// the whole object.
func matchManifest(line string, from, at int, out []Finding) ([]Finding, int) {
	n := name{start: at, end: at + len("kind")}
	if at > 0 && isNameByte(line[at-1]) && !(at == 1 && line[0] == '-') { // of a diff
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
	out, _ = hideSecrets(line, n.escape, out)
	// One can be written into a string of another, such as an annotation.
	for k := 0; k < 8; k = 2*k + 1 {
		if k != n.escape {
			if fs, seen := hideSecrets(line, k, nil); seen {
				out = append(out, fs...)
			}
		}
	}
	return out, len(line)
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
// backslashes before each quote. It reports whether it found one; if not, it
// hides all data.
func hideSecrets(line string, k int, out []Finding) (_ []Finding, seen bool) {
	type object struct {
		secret bool
		data   [2]int
	}
	hide := func(o object) {
		for _, i := range o.data {
			if o.secret && i > 0 {
				out, _ = hideData(line, i, k, 0, out)
			}
		}
	}
	var buf [16]object
	objects, n := buf[:0], len(out)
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
			if key != "kind" && key != "data" && key != "stringData" || len(objects) == 0 {
				continue
			}
			colon := skipHSpace(line, after)
			if colon == len(line) || line[colon] != ':' {
				continue
			}
			switch o := &objects[len(objects)-1]; key {
			case "kind":
				_, list, ok := isSecret(line, skipHSpace(line, colon+1))
				if list && ok { // its items need not say that they are Secrets
					return hideAllData(line, k, 0, out[:n]), true
				}
				o.secret = ok
				seen = seen || ok
			case "data":
				o.data[0] = after
			default:
				o.data[1] = after
			}
		}
	}
	for _, o := range objects { // cut off
		hide(o)
	}
	if !seen { // a quote before the object misleads
		return hideAllData(line, k, 0, out), false
	}
	return out, true
}

// hideAllData hides what is under any data or stringData in a line of JSON.
func hideAllData(line string, k, offset int, out []Finding) []Finding {
	for _, key := range []string{`"data`, `"stringData`} {
		for i := 0; ; {
			j := strings.Index(line[i:], key)
			if j < 0 {
				break
			}
			i += j + len(key)
			if q := i + k; countBackslashesForward(line, i) == k && q < len(line) && line[q] == '"' {
				out, i = hideData(line, q+1, k, offset, out)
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

// hideData hides the values of the object in JSON, or between braces in YAML,
// whose key ends at i. It returns where it stopped reading.
func hideData(line string, i, k, offset int, out []Finding) ([]Finding, int) {
	if i = skipHSpace(line, i); i == len(line) || line[i] != ':' {
		return out, i
	}
	if i = skipHSpace(line, i+1); i == len(line) || line[i] != '{' {
		return out, i
	}
	return hideMembers(line, i+1, k, offset, out)
}

// hideMembers hides the values in key: value, key: value at line[i:]. It
// returns where it stopped reading, which is the start of a member if it
// doesn't understand that.
func hideMembers(line string, i, k, offset int, out []Finding) ([]Finding, int) {
	for {
		i = skipHSpace(line, i)
		start := i
		_, end, inQuotes := quotedWith(line, i, k)
		for !inQuotes && end < len(line) && isNameByte(line[end]) {
			end++
		}
		i = skipHSpace(line, end)
		if end == start || i == len(line) || line[i] != ':' {
			return out, start
		}
		i = skipHSpace(line, i+1)
		v, after, ok := quotedWith(line, i, k)
		if !ok {
			for after = i; after < len(line) && strings.IndexByte(",}", line[after]) < 0 && !strings.HasPrefix(line[after:], " #"); {
				after++
			}
			v = span{i, i + len(strings.TrimRight(line[i:after], " \t"))}
			s := line[v.start:v.end]
			if s == "" || !IsMarker(s) && strings.IndexByte("|>&*!{[", s[0]) >= 0 {
				return out, start
			}
			if inQuotes && (isPlainNumber(s) || s == "true" || s == "false") {
				v.end = v.start // no string, so not from Kubernetes
			}
		}
		out = hideDatum(line, v, ok, offset, out)
		if i = skipHSpace(line, after); i == len(line) || line[i] != ',' {
			return out, i
		}
		i++
	}
}

// quotedWith is quoted for quotes with k backslashes before them.
func quotedWith(line string, i, k int) (v span, after int, ok bool) {
	if v, after, ok = quoted(line, i); !ok || v.start != i+k+1 {
		return span{}, i, false
	}
	return v, after, true
}

func hideDatum(line string, v span, inQuotes bool, offset int, out []Finding) []Finding {
	v.start, v.end = inDefault(line, v.start, v.end)
	s := line[v.start:v.end]
	if s == "" || IsMarker(s) || len(s) <= maxHarmlessLen && isTemplate(s) || !inQuotes && (s == "~" || eqFold(s, "null")) {
		return out
	}
	return append(out, Finding{Rule: "kubernetes-secret", Start: offset + v.start, End: offset + v.end})
}

// maxManifest is how far above kind: Secret its data is looked for. Kubernetes
// allows 1 MiB, which base64 makes a third longer.
const maxManifest = 2 << 20

// holdsFields reports whether a field called apiVersion below key, a field of
// the object, can be anything but the start of another object.
func holdsFields(key string) bool {
	return key == "data" || key == "stringData" || key == "metadata"
}

// isSecretField reports whether a Secret or SecretList can have a field called
// key, or a line that is only a bracket.
func isSecretField(key string) bool {
	return holdsFields(key) || key == "items" || key == "apiVersion" || key == "kind" || key == "type" || key == "immutable" || key == "creationTimestamp" || key == "]" || key == "}"
}

// manifest reads the lines of a Kubernetes Secret or SecretList one by one.
type manifest struct {
	// indent is the column of the object's fields.
	indent int
	// list says that it is a SecretList, whose items need not say that they are
	// Secrets, and inItems that the last field was items.
	list, inItems bool
	// inData says that the last field was data or stringData, and field is the
	// column of it.
	inData bool
	field  int
	// flow says that the data is between braces.
	flow bool
	// key is the column of the last key under data, or -1. Lines further to the
	// right belong to its value. shown says that the value's marker is written,
	// and quote is the one it is in if that did not end yet.
	key   int
	shown bool
	quote byte
	// first says that the next line is the first one of the object, which can
	// have the dash of a list.
	first bool
}

// endsAt reports whether a block of the kind, found at a column while the
// object is read, takes its place.
func (m *manifest) endsAt(kind opens, col int) bool {
	if kind == opensManifest {
		return col <= m.indent // and not one of ownerReferences
	}
	return kind == opensKey || !m.inData
}

// next looks at one line, given with its line break, which starts at offset in
// the text. It appends what to hide to out and returns whether the line still
// belongs to the object and whether it was handled as data.
func (m *manifest) next(line string, offset int, out []Finding) (_ []Finding, inside, data bool) {
	content := line[:trimEOL(line)]
	name, field, blank := manifestField(content)
	col := lineStart(content)
	if m.first {
		col, m.first = field, false
	}
	switch {
	case col == len(content):
		return out, true, m.inData
	case content[col] == '#' && !(m.inData && m.key >= 0 && col > m.key):
		return out, true, false
	case m.inData && (col > m.field || m.quote != 0 && content != "---"):
		n := len(out)
		out = m.datum(line, content, col, offset, out)
		return out, true, len(out) > n || !m.flow // a number, in JSON
	case col < m.indent || col == m.indent && name == "" && !blank:
		return out, false, false // ---, or something after the object
	}
	m.inData = false
	if field == m.indent {
		m.inItems = m.list && name == "items"
	}
	if (name == "data" || name == "stringData") && (m.inItems || !m.list && col == m.indent) {
		m.inData, m.field, m.flow, m.key, m.quote = true, field, false, -1, 0
		out, data = m.dataField(content, offset, out)
		return out, true, data
	}
	if n := len(out); m.inItems {
		out = hideAllData(content, 0, offset, out)
		return out, true, len(out) > n
	}
	return out, true, false
}

// dataField hides what is on the line with data: or stringData: itself.
func (m *manifest) dataField(content string, offset int, out []Finding) ([]Finding, bool) {
	_, end := fieldName(content, m.field)
	start, n := strings.IndexByte(content[end:], '{')+end+1, len(out)
	if start == end || !isBlank(content[skipHSpace(content, end)+1:start-1]) {
		return out, false
	}
	out, i := hideMembers(content, start, 0, offset, out)
	if m.flow = true; i == len(content) || content[i] == '#' {
		return out, true // the rest is on the next lines
	}
	m.inData = false
	v, _ := fieldValue(content, start-1)
	if last := strings.LastIndexByte(content[:v.end], '}'); content[i] != '}' && last > start {
		out = hideDatum(content, span{start, last}, true, offset, out[:n])
	}
	return out, true
}

// datum hides what is in a line under data or stringData.
func (m *manifest) datum(line, content string, col, offset int, out []Finding) []Finding {
	if m.quote != 0 {
		end, after := scanQuoted(content, col, m.quote, 0)
		if after > end {
			m.quote = 0
		}
		if end == col || IsMarker(content[col:end]) {
			return out
		}
		return append(out, Finding{Rule: "kubernetes-secret", Start: offset + col, End: offset + end})
	}
	if m.key >= 0 && col > m.key {
		if m.shown {
			return append(out, Finding{Rule: "kubernetes-secret", Start: offset, End: offset + len(line), hasWith: true})
		}
		m.shown = true
		if IsMarker(content[col:]) {
			return out
		}
		return append(out, Finding{Rule: "kubernetes-secret", Start: offset + col, End: offset + len(content)})
	}
	if content[col] == '}' {
		m.inData = false
		return out
	}
	m.key, m.shown = col, true
	n := len(out)
	if m.flow {
		// There can be several on a line.
		var i int
		if out, i = hideMembers(content, col, 0, offset, out); i == len(content) || content[i] == '#' || content[i] == '}' {
			m.inData = i == len(content) || content[i] != '}'
			return out
		}
	}
	_, end := fieldName(content, col)
	i := skipHSpace(content, end)
	if i < len(content) && content[i] == ':' {
		i = skipHSpace(content, i+1)
	}
	if i == len(content) || isBlockScalar(content[i:]) {
		m.shown = false
		return out[:n]
	}
	v, after := fieldValue(content, i)
	out = hideDatum(content, v, v.start > i, offset, out[:n])
	if m.shown = len(out) > n; v.start > i && v.end == after {
		m.quote = content[i]
	}
	return out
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

// above hides the data of the object that has kind: Secret or kind: SecretList
// in the line at end, where the data is above that line. It reads no more than
// budget.
func (m manifest) above(text string, end int, budget *int, out []Finding) []Finding {
	if _, col, _ := manifestField(text[end:]); lineStart(text[end:]) < col {
		return out // the object starts here, after the dash of a list
	}
	// data is where to start hiding, nested the column of an apiVersion further
	// to the right, or -1, and version where that of the object is, or -1.
	start, data, nested, version := end, -1, -1, -1
	defer func() { *budget -= end - start }()
	for start > 0 {
		start = strings.LastIndexByte(text[:start-1], '\n') + 1
		if end-start > min(maxManifest, *budget) {
			if version < 0 {
				return out
			}
			break
		}
		key, col, blank := manifestField(text[start:])
		if blank {
			continue
		}
		if col > m.indent {
			if key == "apiVersion" && (nested < 0 || col < nested) {
				nested = col
			}
			continue
		}
		// Not those of the object before.
		another := key == "kind" || nested >= 0 && !holdsFields(key) && !(m.list && key == "items")
		if col < m.indent || !isSecretField(key) || another {
			break
		}
		if version >= 0 && key == "apiVersion" {
			data = version // what is above is of another object
			break
		}
		nested = -1
		if line := text[start:lineEnd(text, start)]; key == "apiVersion" {
			data, version = start, start
		} else if startsData(line, key) {
			data = start
		}
		if lineStart(text[start:]) < col {
			break // the dash of a list
		}
	}
	if data < 0 {
		return out
	}
	m.first = true
	for i := data; i < end; {
		eol := lineEnd(text, i)
		out, _, _ = m.next(text[i:eol], i, out)
		i = eol
	}
	return out
}

// startsData reports whether line has only the field key, which is data,
// stringData or the items of a list: its values are in the next lines.
func startsData(line, key string) bool {
	if key != "data" && key != "stringData" && key != "items" {
		return false
	}
	line, _, _ = strings.Cut(line, " #")
	line = strings.TrimRight(line, " \t\r\n{[")
	return line[len(line)-1] == ':'
}

// lineStart returns where the text of a line starts, after its indentation and
// the + or - of a diff.
func lineStart(line string) int {
	if len(line) > 1 && (line[0] == '+' || line[0] == '-' && line[1] != '-' && (line[1] != ' ' || strings.HasPrefix(line[2:], " "))) {
		return skipHSpace(line, 1)
	}
	return skipHSpace(line, 0)
}

// manifestField returns the name of the field on the first line of text and its
// column, which is after the dash of a list. The name is a bracket if the line
// only closes a field, and empty if it is no part of an object.
func manifestField(text string) (key string, col int, blank bool) {
	line := text[:lineEnd(text, 0)]
	line = line[:trimEOL(line)]
	col = lineStart(line)
	for strings.HasPrefix(line[col:], "- ") || line[col:] == "-" {
		col = skipHSpace(line, col+1)
	}
	if col == len(line) || line[col] == '#' {
		return "", col, true
	}
	if strings.IndexByte("]}", line[col]) >= 0 {
		return line[col : col+1], col, false
	}
	key, i := fieldName(line, col)
	inQuotes := i > col+len(key)
	if i = skipHSpace(line, i); i == len(line) || line[i] != ':' || !inQuotes && i+1 < len(line) && !isSpace(line[i+1]) {
		key = "" // such as 12:30:01
	}
	return key, col, false
}
