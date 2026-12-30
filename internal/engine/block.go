package engine

import "strings"

// block is what an earlier line opened: a private key over several lines, a
// name/value pair whose value is on one of the next lines, a YAML block scalar,
// or a Kubernetes Secret.
type block struct {
	pending    pendingField // independent of any built-in block
	customOnly bool
	kind       opens
	// left is how many lines the value of a pair can still be away, and name
	// its name, which is on the line before.
	left int
	name name
	// header is Authorization or Cookie if the pair is one of those.
	header string
	// indent is how far the field that holds a block scalar is indented, and
	// shown says that the scalar's marker is written. quote is the one around
	// a value over several lines.
	indent int
	shown  bool
	quote  byte
	// inQuotes says that the name of a value on the next line is, as in JSON,
	// and list that the values are between brackets.
	inQuotes, list bool
	password       passwordHint // fallback for a single unindented word after a password label

	// column is that of the name of a pair, if other fields can be between it
	// and the value, or -1.
	column int

	// rule is whose a block of base64 is, and width how long its lines are if
	// they are all equal but the last.
	rule  string
	width int

	// inManifest says that the private key is in a Kubernetes Secret, which goes
	// on after it.
	manifest   manifest
	inManifest bool
	// budget is how many bytes may still be read again to find what is above a
	// kind: Secret. Objects in objects could make that all of them, many times.
	budget int

	// field is what is before each line of a private key if a log has them as
	// strings, such as "msg":".
	field string

	// For a private key: whether it is a PGP key, whether a header was before,
	// after which the blank line is part of it, and which lines were.
	pgp, afterHeader    bool
	seenLine, seenShort bool
}

// start opens a block at line[at:], where a private key's header is.
func (b *block) start(line string, kind opens, at int) {
	if (kind == opensCSRF || kind == opensSession || kind == opensPassword) && b.kind != opensNothing {
		return // a lone label must not displace an active block
	}
	*b = block{pending: b.pending, kind: kind, left: 1, indent: -1, column: -1, manifest: b.manifest, inManifest: b.inManifest || b.kind == opensManifest, budget: b.budget}
	if kind == opensHeaders {
		start := at
		for start > 0 && isNameByte(line[start-1]) {
			start--
		}
		b.header, b.indent = headerLine(line[start:at]), lineStart(line)
	}
	if kind == opensPair {
		b.name = name{start: at, end: at}
		for b.name.start > 0 && isNameByte(line[b.name.start-1]) {
			b.name.start--
		}
		b.name.class, b.name.plural = classify(line[b.name.start:at])
		if b.name.inPair(line); b.name.class == classNone {
			b.header = headerLine(line[b.name.start:at])
		}
	}
	if kind == opensPair {
		if strings.HasSuffix(strings.TrimRight(line, " \t\r"), "{") {
			b.left = 4 // "password": {"sensitive": true, "type": "string", "value": "…"}
		} else if key, col, _ := manifestField(line); eqFold(key, "name") || eqFold(key, "key") {
			b.left, b.column = 4, col // and other fields before the value
		}
	}
	if kind == opensManifest {
		value, _, _ := strings.Cut(line[at:], "#")
		b.manifest = manifest{indent: at, list: strings.Contains(value, "SecretList"), key: -1}
	}
	if kind == opensPuTTY {
		b.rule = "putty-key"
	}
	if kind == opensEncoded {
		b.rule, b.shown = "encoded-secret", true
		b.width = trimEOL(line) - at
	}
	if kind == opensText || kind == opensValue || kind == opensQuoted {
		b.indent = len(line) - len(strings.TrimLeft(line[lineStart(line):], " -"))
	}
	if kind == opensText || kind == opensValue {
		for b.name.start = at; b.name.start > 0 && isNameByte(line[b.name.start-1]); {
			b.name.start--
		}
		b.name.class, _ = classify(line[b.name.start:at])
		b.inQuotes = at < len(line) && (line[at] == '"' || line[at] == '\'')
		b.list = strings.HasSuffix(strings.TrimRight(line, " \t"), "[")
	}
	if kind == opensValue || kind == opensPassword {
		b.password = passwordLabel(line, at)
	}
	if kind == opensItem {
		b.indent = lineStart(line)
	}
	if kind == opensQuoted {
		b.quote = line[at-1]
	}
	if kind == opensKey {
		label, _, _ := parsePEMHeader(line[at:])
		b.pgp = strings.Contains(label, "PGP")
		b.field = keyField(line, at)
		b.afterHeader = b.pgp // its headers are optional, the blank line is not
	}
}

// next looks at the next line, given with its line break, which starts at
// offset in the text. It appends what to hide in it to out, and returns whether
// that is all there is to do with the line.
func (b *block) next(line string, offset int, out []Finding) ([]Finding, bool) {
	if b.kind != opensManifest {
		n := len(out)
		skip := false
		if b.kind == opensHeaders {
			out = b.headerItem(line[:trimEOL(line)], offset, out)
		} else if b.kind == opensPair && b.header != "" {
			out = b.headerValue(line[:trimEOL(line)], offset, out)
		} else {
			var f Finding
			if f, skip = b.line(line); f.Start < f.End {
				f.Start, f.End = f.Start+offset, f.End+offset
				out = append(out, f)
			}
		}
		if !b.inManifest || skip || len(out) > n || b.kind != opensNothing && b.kind != opensPair && b.kind != opensHeaders {
			if b.inManifest && b.kind == opensNothing {
				b.kind = opensManifest
			}
			return out, skip
		}
		if b.kind == opensNothing {
			b.kind = opensManifest
		}
	}
	// A pair can be open in a Secret, such as name: password in its metadata.
	out, inside, skip := b.manifest.next(line, offset, out)
	if !inside {
		b.inManifest = false
		if b.kind == opensManifest {
			b.kind = opensNothing
		}
	} else if skip {
		b.kind = opensManifest
	}
	return out, skip
}

// headerValue hides what is in the value of a header that is named in the line
// before.
func (b *block) headerValue(content string, offset int, out []Finding) []Finding {
	b.kind = opensNothing
	at, ok := valueField(content, lineStart(content))
	if !ok {
		return out
	}
	return b.headerAt(content, at, offset, out)
}

// headerItem is headerValue for the next item of a list of them: "…", in JSON or
// - … in YAML.
func (b *block) headerItem(content string, offset int, out []Finding) []Finding {
	at := lineStart(content)
	if at == len(content) {
		return out
	}
	if strings.HasPrefix(content[at:], "- ") && at >= b.indent {
		at = skipHSpace(content, at+1)
	} else if _, _, ok := quoted(content, at); !ok || at <= b.indent {
		at = len(content)
	}
	if at == len(content) {
		b.kind = opensNothing
		return out
	}
	return b.headerAt(content, at, offset, out)
}

// headerAt hides what is in the header's value at content[at:].
func (b *block) headerAt(content string, at, offset int, out []Finding) []Finding {
	n, rule := len(out), "cookie"
	switch v, _, ok := quoted(content, at); {
	case b.header == "Authorization: ":
		rule = "authorization-header"
		out, _ = parseAuthValue(content, at, out)
	case ok:
		out, _ = cookies(content[:v.end], v.start, b.header == "Set-Cookie: ", false, out)
	default:
		out, _ = cookies(content, at, b.header == "Set-Cookie: ", false, out)
	}
	for i := n; i < len(out); i++ {
		out[i].Rule = rule
		out[i].Start += offset
		out[i].End += offset
	}
	return out
}

// line is next for all but a Kubernetes Secret.
func (b *block) line(line string) (f Finding, skip bool) {
	bodyEnd := trimEOL(line)
	content := line[:bodyEnd]
	if b.kind == opensCSRF || b.kind == opensSession {
		i := djangoColumn(content)
		if i == len(content) && b.left > 0 {
			b.left--
			return f, false
		}
		kind := b.kind
		b.kind = opensNothing
		return djangoValue(content, i, kind), false
	}
	if b.kind == opensText {
		start := lineStart(content)
		if start == len(content) {
			return f, true
		}
		if start > b.indent && (b.shown || b.name.class == classStrong || b.name.class.fits(content[start:])) {
			if b.shown {
				return Finding{Rule: "named-value", Start: 0, End: len(line), hasWith: true}, true
			}
			b.shown = true
			if IsMarker(content[start:]) {
				return f, true
			}
			return Finding{Rule: "named-value", Start: start, End: bodyEnd}, true
		}
		b.kind = opensNothing
		return f, false
	}
	if b.kind == opensPassword {
		if isBlank(content) && b.left > 0 {
			b.left--
			return f, false
		}
		b.kind = opensNothing
		return b.password.value(content), false
	}
	if b.kind == opensValue {
		if key, col, _ := manifestField(content); len(key) < 2 || col <= b.indent || content[lineStart(content)] == '-' || b.name.class != classStrong {
			return b.value(content), false
		}
		// db_password:
		//   sensitive: true
		//   value: …
		b.kind, b.left = opensPair, 5
	}
	if b.kind == opensItem {
		b.kind = opensNothing
		at := lineStart(content)
		if at != b.indent || at == len(content) {
			return f, false
		}
		v, _, ok := quoted(content, at)
		if !ok && strings.HasPrefix(content[at:], "- ") {
			v, _ = fieldValue(content, skipHSpace(content, at+1))
		}
		if s := content[v.start:v.end]; isOption(s) || len(s) <= maxHarmlessLen && harmless(s) {
			return f, false
		}
		return Finding{Rule: "named-value", Start: v.start, End: v.end}, false
	}
	if b.kind == opensQuoted {
		start := lineStart(content)
		if start == len(content) {
			return f, false
		}
		if start <= b.indent {
			b.kind = opensNothing
			return f, false
		}
		end, after := scanQuoted(content, start, b.quote, 0)
		if after > end {
			b.kind = opensNothing
		}
		if IsMarker(content[start:end]) {
			return f, after == end
		}
		return Finding{Rule: "named-value", Start: start, End: end}, after == end
	}
	if b.kind == opensPair {
		if at := lineStart(content); at == len(content) || content[at] == '#' {
			return f, false
		} else if at <= b.indent {
			b.kind = opensNothing
			return f, false
		}
		nested := false
		if key, col, _ := manifestField(content); b.column >= 0 {
			if start := lineStart(content); start < b.column || start == b.column && (col > start || key == "" || eqFold(key, "name") || eqFold(key, "key")) {
				b.kind = opensNothing // another item
				return f, false
			}
			nested = col != b.column
		}
		if b.left--; b.left == 0 || strings.IndexByte(content, '}') >= 0 {
			b.kind = opensNothing
		}
		if nested {
			return f, false // example: {value: …}
		}
		at, ok := valueField(content, lineStart(content))
		if at > 0 && (at == len(content) || isComment(content, at)) && !b.name.weak {
			b.start(content, opensValue, at)
			b.name.class = classStrong
			return f, false
		}
		if ok {
			b.kind = opensNothing
			if isBlockScalar(content[skipYAMLProperty(content, at):]) && !b.name.weak {
				b.start(content, opensText, at)
				b.name.class = classStrong
				return f, false
			}
			if v, after, ok := quoted(content, at); ok && v.end == after && !b.name.weak {
				b.start(content, opensQuoted, v.start)
				if IsMarker(content[v.start:v.end]) {
					return f, false
				}
				return Finding{Rule: "named-value", Start: v.start, End: v.end}, false
			}
			n := name{class: b.name.class, plural: b.name.plural, weak: b.name.weak, env: b.name.env}
			if q := content[lineStart(content)]; q == '"' {
				n.quote = q // of "value", in JSON
			}
			var buf [1]Finding
			if fs, _ := hideValue(content, at, formPair, n, buf[:0], 0); len(fs) > 0 {
				f = fs[0]
				f.Rule = "named-value"
				if b.name.class == classStrong && !b.name.weak && content[at-1] == ' ' && f.Start == at {
					f.End = wholeWord(content, f.End)
				}
			}
		}
		return f, false
	}

	if b.kind == opensPuTTY || b.kind == opensEncoded {
		lead := skipHSpace(content, 0)
		if r, end := scanBase64(content, lead); r.n < 4 || end != len(content) || b.width > 0 && r.n > b.width {
			b.kind = opensNothing
			return Finding{}, false
		}
		if len(content)-lead < b.width {
			b.kind = opensNothing // the last line
		}
		if b.shown {
			return Finding{Rule: b.rule, End: len(line), hasWith: true}, true
		}
		b.shown = true
		return Finding{Rule: b.rule, Start: lead, End: len(content)}, true
	}

	return b.keyLine(line)
}

// value looks for the value of a field in the lines after it: one word or a
// string in quotes, and nothing else, or a list of them.
func (b *block) value(content string) (f Finding) {
	start := lineStart(content)
	if start == len(content) || content[start] == '#' {
		// YAML can continue past comments and blank lines. A log label
		// expires after one blank line or any intervening text.
		if start == len(content) && b.left > 0 {
			b.left--
		} else {
			b.password = noPassword
		}
		return f
	}
	hint := b.password
	b.password = noPassword
	b.kind = opensNothing
	item := start >= b.indent && strings.HasPrefix(content[start:], "- ")
	if item {
		start = skipHSpace(content, start+1)
	}
	v, after, ok := quoted(content, start)
	if start <= b.indent && !(ok && b.inQuotes && start == b.indent) || start == len(content) {
		if hint != noPassword && start == 0 {
			return hint.value(content)
		}
		return f
	}
	if !ok {
		after = start
		for after < len(content) && !isSpace(content[after]) {
			after++
		}
		if b.list && content[after-1] == ',' {
			after--
		}
		v = span{start, after}
	}
	if v.start == v.end {
		return f
	}
	s := content[v.start:v.end]
	if ok && b.inQuotes && after < len(content) && content[after] == ',' {
		after = len(content) // another field follows
	}
	closing := " \t,"
	if ok {
		closing = " \t,]}" // of JSON
	}
	if rest := strings.Trim(content[after:], closing); rest != "" && rest[0] != '#' ||
		!ok && (strings.IndexByte("-[{<(&*!|>", s[0]) >= 0 || s[len(s)-1] == ':') {
		return f
	}
	if item || b.list && s[0] != ']' {
		b.kind = opensValue // until something else follows
	}
	if len(s) <= maxHarmlessLen && harmless(s) || b.name.class != classStrong && !b.name.class.fits(s) {
		return f
	}
	f = Finding{Rule: "named-value", Start: v.start, End: v.end}
	if b.list && b.inQuotes && !ok {
		f.with, f.hasWith = quotedMarker('"', 0), true // a number
	}
	return f
}

// isBlockScalar reports whether s is | or > as YAML writes it before a value
// on the next lines.
func isBlockScalar(s string) bool {
	if s == "" || s[0] != '|' && s[0] != '>' {
		return false
	}
	s = strings.TrimLeft(s[1:], "+-123456789")
	s = strings.TrimLeft(s, " \t\r")
	return s == "" || s[0] == '#'
}
