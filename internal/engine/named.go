package engine

import (
	"encoding/base64"
	"strings"
)

// form is how a name and its value are written.
type form uint8

const (
	formNone    form = iota
	formAssign       // name=value, name := value, name => value, ["name"] = value
	formField        // "name": "value"
	formColon        // name: value
	formFlag         // --name value, "--name", "value"
	formElement      // <name>value</name>
	formPair         // name: NAME, value: VALUE
	formSpace        // name value
)

// matchNamedValue hides the value beside a name that says it is a secret.
func matchNamedValue(line string, from, at int, out []Finding) ([]Finding, int) {
	start, end := at, at
	for start > from && isNameByte(line[start-1]) {
		start--
	}
	for end < len(line) && isNameByte(line[end]) {
		end++
	}
	// Anchors before next are in the same name.
	next := end
	start = skipEscape(line, start, end)
	for end > start && line[end-1] == '.' {
		end--
	}
	if start >= end || end-start > maxNameLen || strings.HasSuffix(line[:start], "checksum/") {
		return out, next
	}
	c, plural := classify(line[start:end])
	if c == classNone || c == classReference {
		return out, next
	}
	n := name{start: start, end: end, class: c, plural: plural}
	n.readQuote(line)
	if n.quote == 0 && n.readPhrase(line, from) {
		c = n.class
	}

	if after, ok := n.pairValue(line); ok {
		if !c.maybe() {
			return out, next
		}
		n.inPair(line)
		if after == len(line) {
			// The value is on the next line.
			return append(out, Finding{Start: end, End: end, opens: opensPair}), next
		}
		return hideValue(line, after, formPair, n, out, next)
	}
	f, val := n.separator(line)
	if c == classPass && f == formAssign && val == end+1 && start > 0 && line[start-1] == ';' && val < len(line) && strings.IndexByte("/$", line[val]) < 0 {
		c, n.class = classStrong, classStrong // Server=db;Uid=app;Pwd=…
	}
	if f == formNone || val >= len(line) || (f == formColon || f == formField) && isComment(line, val) {
		outer, after := n.outer()
		if startsLine(line, outer) && flagHidesNext(line[start:end]) {
			rest := strings.TrimRight(line[after:], " \t")
			if rest == "" && strings.HasSuffix(line[:outer], "- ") || rest == "," && n.quote != 0 {
				return append(out, Finding{Start: end, End: end, opens: opensItem}), next // - --password
			}
		}
		if i := outer; f == formField { // {"password":
			for i > 0 && isSpace(line[i-1]) {
				i--
			}
			if i > 0 && (line[i-1] == '{' || line[i-1] == ',') {
				outer = 0
			}
		}
		if c >= classToken && (f == formColon || f == formField) && startsLine(line, outer) {
			return append(out, Finding{Start: end, End: end, opens: opensValue}), next
		}
		return out, next
	}
	if c == classStrong && line[val] == '{' && f != formFlag && f != formSpace {
		// "password": {"value": "…"}
		if i := skipHSpace(line, val+1); i == len(line) || line[i] == '\r' {
			return append(out, Finding{Start: end, End: end, opens: opensPair}), next
		}
		// The field can come after others: {"sensitive": true, "value": "…"}.
		fields := line[:min(len(line), val+maxHarmlessLen)]
		if i := strings.IndexByte(fields[val:], '}'); i >= 0 {
			fields = fields[:val+i]
		}
		if i := strings.Index(fields[val:], `value`); i > 0 {
			if i, ok := valueField(line, val+i); ok {
				return hideValue(line, i, formField, n, out, next)
			}
		}
	}
	if outer, _ := n.outer(); c >= classToken && (f == formColon || f == formField) && startsLine(line, outer) && isBlockScalar(line[skipYAMLProperty(line, val):]) {
		return append(out, Finding{Start: end, End: end, opens: opensText}), next
	}
	if before := strings.TrimRight(line[max(from, n.start-2):n.start], `"'`); f == formColon && (n.quote == 0 && strings.HasSuffix(before, "$") || isUserFlag(line[:n.start])) {
		return out, next // curl -u "$TOKEN:"
	}
	if start > 1 && line[start-2:start] == "${" && line[end] == ':' {
		// ${TOKEN:-default} is the only one of these with a value in it.
		if val = end + 2; val >= len(line) || line[val-1] != '-' && line[val-1] != '=' || line[val] == '}' {
			return out, next
		}
	}
	if f == formColon && line[start:end] == "PASS" || f == formAssign && isProtoField(line, start, val) {
		return out, next // PASS: TestLogin, string password = 3;
	}
	if f == formFlag && n.quote == 0 && isUsage(line, start, end, val) {
		return out, next
	}
	if f == formColon && (isURLUser(line, start) || val == end+1 && start > 1 && line[start-1] == '/' && isWord(line[start-2])) {
		return out, next // https://x-access-token:…@host, image: example/access-token:v1
	}
	if !n.holdsSecret(line, f, val) {
		// "API key: …": the words before it complete the name.
		if n.quote == 0 && f != formFlag && (f != formSpace || isAlpha(line[n.start])) && n.joined(line, from) {
			n.unsure = true
			n.weak = f == formSpace
		} else if f != formSpace {
			n.unsure = true
			n.weak = true
			n.env = n.start < n.end-4 && isAllUpperName(line[n.start:n.end])
		} else {
			return out, next
		}
	}
	if outer, _ := n.outer(); line[val] == '[' && c >= classToken && (f == formColon || f == formField) && startsLine(line, outer) && isBlank(line[val+1:]) {
		return append(out, Finding{Start: end, End: end, opens: opensValue}), next
	}
	if line[val] == '[' && (c == classStrong || f == formAssign) && !strings.HasPrefix(line[val:], Marker) {
		return hideList(line, val, f, n, out, next)
	}
	if line[val] == '[' && f == formField { // a list of tokens may be one of words
		n.weak = true
		return hideList(line, val, f, n, out, next)
	}
	return hideValue(line, val, f, n, out, next)
}

// hideList hides what is in the list that starts at line[at:], as JSON, YAML or
// a program prints it: ["a", "b"], [a, b] or [a b].
func hideList(line string, at int, f form, n name, out []Finding, next int) ([]Finding, int) {
	if n.unsure { // it may be read again for the next name
		line = line[:min(len(line), at+2*maxHarmlessLen)]
	}
	plural := n.plural
	glued := line[at-1] == ':' || line[at-1] == '='
	bare := glued || f == formAssign || f == formField // whether values can be without quotes
	if n.class == classStrong {
		n.plural = false // in a list, a number is a value and not a count
	}
	if f == formColon && !glued {
		outer, _ := n.outer()
		bare = plural && startsLine(line, outer)
	}
	for i := at + 1; ; {
		i = skipHSpace(line, i)
		v, after, ok := quoted(line, i)
		if !ok && strings.HasPrefix(line[i:], Marker) {
			v = span{i, i}
			after = i + len(Marker)
		} else if !ok {
			for after = i; bare && after < len(line) && line[after] != ',' && line[after] != ']' && !isSpace(line[after]); {
				after++
			}
			v = span{i, after}
			if i == after || !glued && after < len(line) && isSpace(line[after]) {
				return out, next // [press enter]
			}
			if s := line[i:after]; f == formField && !glued && !isJSONNumber(s) && s != "null" {
				return out, next
			}
		}
		s := line[v.start:v.end]
		if s != "" && !n.keeps(s, f) {
			fi := Finding{Start: v.start, End: v.end}
			if !ok && f == formField && isJSONNumber(s) {
				fi.with, fi.hasWith = quotedMarker(n.quote, n.escape), true
			}
			out = append(out, fi)
		}
		if !n.unsure {
			next = max(next, after)
		}
		if i = skipHSpace(line, after); i < len(line) && line[i] == ',' {
			i++
		} else if i == after || !glued {
			return out, next
		}
	}
}

// isProtoField reports whether line[val:] is the number of a field in a
// protocol buffer: string password = 3;
func isProtoField(line string, start, val int) bool {
	i := val
	for i < len(line) && i-val < 6 && isDigit(line[i]) {
		i++
	}
	return i > val && i < len(line) && (line[i] == ';' || strings.HasPrefix(line[i:], " [")) && line[val-1] == ' ' &&
		start > 1 && line[start-1] == ' ' && isWord(line[start-2])
}

// isUsage reports whether a flag that ends at end is in a help text, where a
// placeholder or a description follows: --token TOKEN, --token     API token.
func isUsage(line string, start, end, val int) bool {
	i := val
	for i < len(line) && (isUpper(line[i]) || line[i] == '_') {
		i++
	}
	if i > val && (i == len(line) || isSpace(line[i])) {
		c, _ := classify(line[val:i])
		return c != classNone
	}
	for i < len(line) && i-val < maxPrefix && !isSpace(line[i]) {
		i++
	}
	return val > end+1 && i+1 < len(line) && line[i] == ' ' && isWord(line[i+1]) && startsOption(line[:start])
}

// startsOption reports whether a flag after before is the first thing on its
// line, but for a short form of it: -t, --token.
func startsOption(before string) bool {
	if len(before) > maxHarmlessLen {
		return false
	}
	i := skipHSpace(before, 0)
	return i == len(before) || len(before)-i == len("-t, ") && before[i] == '-' && before[i+2] == ','
}

// isURLUser reports whether the name at start is in the user part of a URL.
func isURLUser(line string, start int) bool {
	i := start
	for i > 0 && start-i < maxPrefix && !isSpace(line[i-1]) && line[i-1] != '"' && line[i-1] != '/' {
		i--
	}
	return i >= 3 && strings.HasSuffix(line[:i], "//")
}

// name is a name found in a line, at line[start:end].
type name struct {
	start, end int
	class      class
	plural     bool
	quote      byte // the quote around it, or 0
	escape     int  // number of backslashes before that quote
	// unsure asks for a value that looks like a credential, weak for one that
	// cannot be much else.
	unsure, weak bool
	// env says that the name is that of an environment variable: HEROKU_KEY.
	env bool
	// long says that the start of a long value was enough to tell.
	long bool
}

// inPair sets what value to ask for when the name is in a pair like
// {"name": "KEY", "value": "us-east-1"}.
func (n *name) inPair(line string) {
	n.weak = n.class < classSecret
	n.env = isAllUpperName(line[n.start:n.end])
}

func isNameByte(c byte) bool { return isAlnum(c) || c == '_' || c == '.' || c == '-' }

// readQuote finds the quotes around the name.
func (n *name) readQuote(line string) {
	k := countBackslashesForward(line, n.end)
	if i := n.end + k; i < len(line) && n.start > 0 && (line[i] == '"' || line[i] == '\'') &&
		line[n.start-1] == line[i] && backslashes(line, n.start-1)%(2*(k+1)) == k {
		n.quote, n.escape = line[i], k
	}
}

// readPhrase reads a name of several words in quotes, "API key", of which the
// last one was found.
func (n *name) readPhrase(line string, from int) bool {
	k := countBackslashesForward(line, n.end)
	i := n.end + k
	if n.start == 0 || line[n.start-1] != ' ' || i+1 >= len(line) || line[i] != '"' || line[i+1] != ':' {
		return false
	}
	start := n.start - 1
	for start > from && n.start-start < maxPrefix && (isAlnum(line[start-1]) || line[start-1] == ' ' || line[start-1] == '_') {
		start--
	}
	if start == 0 || line[start-1] != '"' || backslashes(line, start-1) != k {
		return false
	}
	n.start, n.quote, n.escape = start, '"', k
	n.class, n.plural = classify(line[n.start:n.end])
	return true
}

// outer returns the name's bounds with its quotes.
func (n *name) outer() (start, end int) {
	if n.quote == 0 {
		return n.start, n.end
	}
	return n.start - 1 - n.escape, n.end + n.escape + 1
}

// separator returns how the value is written and where it starts.
func (n *name) separator(line string) (form, int) {
	start, end := n.outer()
	i := skipHSpace(line, end)
	if i >= len(line) {
		return formNone, 0
	}
	if line[i] == '[' && i > end && n.quote == 0 {
		// aws configure asks: AWS Secret Access Key [None]: …
		if j := strings.Index(line[i:min(len(line), i+64)], "]:"); j >= 0 {
			return formColon, skipHSpace(line, i+j+2)
		}
	}
	flag := isLongFlag(line[n.start:n.end]) || line[n.start] == '-' && n.class == classStrong
	if n.quote != 0 {
		switch {
		case line[i] == ':' && !isDoubleColonOrAssign(line, i):
			val := skipHSpace(line, i+1)
			// Kubernetes writes: volume "db-password" : secret "db-password" not found
			if i > end && val < len(line) && isAlpha(line[val]) {
				return formNone, 0
			}
			return formField, val
		case assignOpLen(line, i) > 0:
			return formAssign, skipHSpace(line, i+assignOpLen(line, i))
		case line[i] == ']' && start > 0 && line[start-1] == '[':
			// os.environ["DB_PASSWORD"] = "…"
			if i = skipHSpace(line, i+1); assignOpLen(line, i) > 0 {
				return formAssign, skipHSpace(line, i+assignOpLen(line, i))
			}
		case flag && line[i] == ',' && isListElemBefore(line, start):
			return formFlag, skipHSpace(line, i+1)
		}
		return formNone, 0
	}
	switch op := assignOpLen(line, i); {
	case op == 1 && i == end:
		// name= value has no value, name= "value" has, as has a whole line.
		if val := skipHSpace(line, i+1); val < len(line) && (line[val] == '"' || line[val] == '\'' ||
			val > i+1 && startsLine(line, start) && isOneValue(restOfLine(line, val))) {
			return formAssign, val
		}
		return formAssign, i + 1
	case op > 0:
		return formAssign, skipHSpace(line, i+op)
	case strings.HasPrefix(line[i:], "?="), strings.HasPrefix(line[i:], "::="), strings.HasPrefix(line[i:], ":::="): // make
		return formAssign, skipHSpace(line, strings.IndexByte(line[i:], '=')+i+1)
	case line[i] == ':' && !isColonExcluded(line, i):
		return formColon, skipHSpace(line, i+1)
	case line[i] == '>' && i == end && start > 0 && line[start-1] == '<':
		return formElement, i + 1
	case i > end && flag:
		return formFlag, i
	case i > end:
		return formSpace, i
	}
	return formNone, 0
}

// isOneValue reports whether s, after name= and a space, is a value with maybe a
// comment after it, and not another name=value.
func isOneValue(s string) bool {
	s, _, _ = strings.Cut(s, " #")
	s = strings.TrimRight(s, " \t")
	if strings.IndexByte(s, ' ') >= 0 {
		return false
	}
	body := strings.TrimRight(s, "=") // base64
	return !hasNameEqAfter(s, 0, false) || strings.IndexByte(body, '=') < 0 && isRandom(body, false)
}

// holdsSecret is the policy for text: whether the value beside the name is a
// secret unless it plainly is not.
func (n *name) holdsSecret(line string, f form, val int) bool {
	switch {
	case f == formSpace:
		before := line[max(0, n.start-maxHarmlessLen):n.start]
		n.unsure = !strings.Contains(before, "machine ") || !strings.Contains(before, " login ") // .netrc
		if w := line[n.start:n.end]; (w == "requirepass" || w == "masterauth") && startsLine(line, n.start) {
			_, after, ok := quoted(line, val)
			n.unsure = !(ok && after == len(strings.TrimRight(line, " \t\r"))) && !isOneValue(line[val:]) // redis.conf
		}
		return n.class == classStrong
	case n.class == classStrong:
		return true
	case f == formFlag || f == formElement:
		return n.class.likely()
	case isAllUpperName(line[n.start:n.end]):
		return n.class >= classSecret
	case f == formColon && n.class == classToken && startsLine(line, n.start):
		v, after, ok := quoted(line, val) // token: "…", as in a kubeconfig
		if !ok {
			// Other files have it without quotes, below a user or another field.
			rest, _, _ := strings.Cut(line[val:], " #")
			v = span{val, val + len(strings.TrimRight(rest, " \t\r"))}
			return isSpace(line[0]) && isCredential(line[v.start:v.end])
		}
		return v.end < after && strings.IndexByte(line[v.start:v.end], ' ') < 0
	default:
		return n.class.likely() && f != formColon
	}
}

// joined reports whether the name is the end of one written as separate words,
// such as Client Secret or API key.
func (n *name) joined(line string, from int) bool {
	i := n.start - 1
	if i <= from || line[i] != ' ' {
		return false
	}
	for i > from && isAlnum(line[i-1]) {
		i--
	}
	c, _ := classify(line[i:n.end])
	return c == classStrong
}

// pairValue reports whether the name is itself the value of a field called
// name or key, as in {"name": "DB_PASSWORD", "value": "…"}, and returns where
// the value field's value starts: len(line) if it is on the next line.
func (n *name) pairValue(line string) (int, bool) {
	start, end := n.outer()
	i := start
	for i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
		i--
	}
	if i == 0 || line[i-1] != ':' && line[i-1] != '=' {
		return 0, false
	}
	i--
	for i > 0 && (line[i-1] == '"' || line[i-1] == '\'' || line[i-1] == '\\' || line[i-1] == ' ') {
		i--
	}
	field := i
	for field > 0 && isNameByte(line[field-1]) {
		field--
	}
	field = skipEscape(line, field, i)
	if f := line[field:i]; !eqFold(f, "name") && !eqFold(f, "key") {
		return 0, false
	}
	i = skipHSpace(line, end)
	if i < len(line) && line[i] == ',' {
		i = skipHSpace(line, i+1)
	}
	if i == len(line) || line[i:] == "\r" || i > end && line[i] == '#' {
		return len(line), true
	}
	return valueField(line, i)
}

// valueField returns where the value starts if line[i:] is value: … or
// "value": … or value=….
func valueField(line string, i int) (int, bool) {
	i += countBackslashesForward(line, i)
	if i < len(line) && (line[i] == '"' || line[i] == '\'') {
		i++
	}
	const field = "value"
	if len(line)-i < len(field) || !eqFold(line[i:i+len(field)], field) {
		return 0, false
	}
	i += len(field)
	i += countBackslashesForward(line, i)
	if i < len(line) && (line[i] == '"' || line[i] == '\'') {
		i++
	}
	i = skipHSpace(line, i)
	if i == len(line) || line[i] != ':' && line[i] != '=' {
		return 0, false
	}
	i = skipHSpace(line, i+1)
	return i, i < len(line)
}

// hideValue appends the value at line[at:], if it is one to hide, and returns
// the first position after it, or next if nothing was hidden.
func hideValue(line string, at int, f form, n name, out []Finding, next int) ([]Finding, int) {
	if limit := at + maxHarmlessLen/2; (n.unsure || n.weak) && limit < len(line) {
		// Decide on the start of a long value. Reading to its end for each of
		// the names in it would take forever.
		if fs, _ := hideValue(line[:limit], at, f, n, out, next); len(fs) == len(out) {
			return out, next
		}
		n.long = true
	}
	// kubectl describe prints two spaces and then the value, which is not YAML.
	described := f == formColon && strings.HasSuffix(line[:at], "  ") && strings.IndexByte("!&*", line[at]) >= 0 && isAllUpperName(line[n.start:n.end])
	if (f == formColon || f == formPair) && !described {
		at = skipYAMLProperty(line, at)
	}
	if f == formAssign { // Terraform, for a value that is new
		for _, old := range []string{`null -> "`, `"" -> "`} {
			if strings.HasPrefix(line[at:], old) {
				at += len(old) - 1
			}
		}
	}
	k := countBackslashesForward(line, at)
	if q := at + k; q < len(line) && (line[q] == '"' || line[q] == '\'') {
		start := q + 1
		end, after := scanQuoted(line, start, line[q], k)
		if n.quote != 0 && f == formFlag {
			if i := skipHSpace(line, after); i < len(line) && line[i] == ':' {
				return out, next // {"flag": "--password", "user": …}
			}
		}
		if n.opensQuoted(line, f, end, after, k) && line[start:end] == "" {
			return append(out, Finding{Start: start, End: end, opens: opensQuoted}), after
		}
		if end < after { // the quote ends on this line
			start, end = inDefault(line, start, end)
		}
		v := line[start:end]
		// Terraform shows a change as "old" -> "new".
		if i := skipHSpace(line, after); f == formAssign && (v == Marker || len(v) <= maxHarmlessLen && isMask(v)) && strings.HasPrefix(line[i:], `-> "`) {
			return hideValue(line, i+3, f, n, out, after)
		}
		if k == 0 && len(v) <= maxHarmlessLen && (v == "" || isTemplate(v)) && !n.weak && (f == formAssign || f == formFlag) {
			if tail := wordTail(line, after); tail-after >= 4 {
				return append(out, Finding{Start: after, End: tail}), tail // "$USER"hunter2
			}
		}
		if v == "" || v == Marker || isEncrypted(v) {
			return out, after
		}
		if f == formFlag && isOption(v) || n.keeps(v, f) && !(isTemplate(v) && n.opensQuoted(line, f, end, after, k)) {
			return out, next
		}
		if n.opensQuoted(line, f, end, after, k) {
			return append(out, Finding{Start: start, End: end, opens: opensQuoted}), after
		}
		out = append(out, Finding{Start: start, End: end})
		if k == 0 && (f == formAssign || f == formFlag) {
			out, after = hideTail(line, after, out)
		}
		// Terraform shows a change as "old" -> "new".
		if i := skipHSpace(line, after); f == formAssign && strings.HasPrefix(line[i:], `-> "`) && !strings.HasSuffix(line[:start-1-k], "-> ") {
			return hideValue(line, i+3, f, n, out, after)
		}
		return out, after
	}

	if strings.HasPrefix(line[at:], "<%") { // <%= ENV["SECRET_KEY_BASE"] %>
		return out, next
	}
	if n.quote != 0 && f == formFlag || f == formFlag && isOption(line[at:]) || !described && isNonScalarStart(line, at, f) || isPlaceholder(line, at) {
		return out, next
	}
	if isCall(line, at) {
		return out, next
	}
	var end int
	switch {
	case f == formElement:
		end = strings.IndexByte(line[at:], '<')
		if end <= 0 || !strings.HasPrefix(line[at+end:], "</") {
			return out, next
		}
		end += at
	default:
		end = scanUnquoted(line, at)
		if end > at+1 && line[end-1] == '.' && line[end-2] != '.' && (end == len(line) || isSpace(line[end])) {
			end-- // the end of a sentence
		}
	}
	if end <= at {
		return out, next
	}
	if f == formPair && startsLine(line, n.start) {
		end = restOfValue(line, end)
	}
	if v := line[at:end]; v == Marker || isEncrypted(v) {
		return out, end
	}
	at, end = inDefault(line, at, end)
	v := line[at:end]
	if !n.weak && (f == formAssign || f == formFlag) && len(v) <= maxHarmlessLen {
		if isTemplate(strings.TrimSuffix(v, Marker)) && strings.HasSuffix(v, Marker) {
			return out, end
		}
		if isTemplate(v) {
			if tail := wordTail(line, end); tail-end >= 4 {
				return append(out, Finding{Start: end, End: tail}), tail // ${USER}"hunter2"
			}
		}
	}
	if n.keeps(v, f) || isExpression(line, at, end, f) || f == formColon && line[n.start:n.end] == "secretKey" && isLowerWords(v) && (isKeyName(v) || strings.HasSuffix(line[:n.start], "- ")) {
		return out, next
	}
	if f == formColon && messageWords.has(v) && end+1 < len(line) && line[end] == ' ' && (isLower(line[end+1]) || isDigit(line[end+1])) {
		return out, next
	}
	if f == formColon && (isSize(v, line[end:]) || isGenericType(v)) {
		return out, next
	}
	if f == formColon && !startsLine(line, n.start) {
		if isError(line, at, end) {
			return out, next
		}
	} else if f == formColon && !n.unsure {
		end = restOfValue(line, end)
		if line[at-1] == ' ' {
			end = wholeWord(line, end)
		}
	}
	if f == formAssign && end < len(line) && isQuotedArgument(line, n.start, line[end]) {
		end, _ = scanQuoted(line, end, line[n.start-1], 0)
	}
	if f == formField && isJSONNumber(v) && (end == len(line) || isJSONDelim(line[end])) {
		return append(out, Finding{Start: at, End: end, with: quotedMarker(n.quote, n.escape), hasWith: true}), end
	}
	out = append(out, Finding{Start: at, End: end})
	if (f == formAssign || f == formFlag) && end < len(line) && strings.IndexByte("\"'\\", line[end]) >= 0 {
		start := end
		for tail := wordTail(line, end); tail > end; tail = wordTail(line, end) {
			end = scanUnquoted(line, tail)
		}
		if end > start {
			out = append(out, Finding{Start: start, End: end, hasWith: true})
		}
	}
	return out, end
}

// opensQuoted reports whether the value in quotes, which ends at end, goes on in
// the next lines.
func (n *name) opensQuoted(line string, f form, end, after, k int) bool {
	if after != len(line) || end != after || k > 0 || f != formColon && f != formField || n.class != classStrong || n.unsure {
		return false
	}
	outer, _ := n.outer()
	return startsLine(line, outer)
}

// hideTail removes what wordTail finds at i: "pass"word is one secret.
func hideTail(line string, i int, out []Finding) ([]Finding, int) {
	end := wordTail(line, i)
	if end > i {
		out = append(out, Finding{Start: i, End: end, hasWith: true})
	}
	return out, end
}

// wordTail returns the end of what follows the quote at or before i without a
// space, which to a shell is the same word, or i if that is something else.
func wordTail(line string, i int) int {
	for i < len(line) {
		if i+1 < len(line) && strings.IndexByte("!@#%^*~+-", line[i]) >= 0 && isWord(line[i+1]) {
			i++
		} else if i+2 < len(line) && line[i] == '\\' && (line[i+1] == '"' || line[i+1] == '\'') && isWord(line[i+2]) && strings.IndexByte(line[max(0, i-maxHarmlessLen):i], '"') < 0 {
			i += 2 // PASSWORD=pass\"word, and not in a string
		} else if !isWord(line[i]) {
			v, after, ok := quoted(line, i)
			if !ok || v.end == after || v.start == v.end || isSpace(line[v.start]) || strings.IndexByte(",;:)}]>/", line[v.start]) >= 0 {
				break
			}
			i = after
		}
		for i < len(line) && isWord(line[i]) {
			i++
		}
	}
	return i
}

// keeps reports whether v, beside the name, is plainly not a secret.
func (n *name) keeps(v string, f form) bool {
	if n.long && len(v) > maxHarmlessLen/4 {
		return false
	}
	if n.weak && !n.class.fits(v) && !(n.env && isRandom(v, false)) || n.unsure && !n.weak && !isCredential(v) && !n.class.fits(v) {
		return true
	}
	if len(v) > maxHarmlessLen {
		return false
	}
	return n.plural && isPlainNumber(v) || f == formFlag && flagProseWords.has(v) || harmless(v)
}

// fits reports whether v, beside a name that only may hold a secret, can hardly
// be anything else.
func (c class) fits(v string) bool {
	if c == classPass {
		return isPassword(v)
	}
	return isRandom(v, c < classSecret) || isBasicAuth(v) || c == classToken && isBootstrapToken(v)
}

// isBootstrapToken reports whether v is a token of kubeadm: abcdef.0123456789abcdef.
func isBootstrapToken(v string) bool {
	return len(v) == 23 && v[6] == '.' && strings.Trim(v, "abcdefghijklmnopqrstuvwxyz0123456789") == "." && contentOf(v).digit
}

// isPassword reports whether v, the value of pass or pwd, can be a password: it
// is not a count, a directory or a word that says how a test went.
func isPassword(v string) bool {
	v = v[:min(len(v), maxHarmlessLen/2)]
	return len(v) >= 6 && !isLowerWords(v) && !isNumeric(v) &&
		strings.IndexByte("/~.$%", v[0]) < 0 && !strings.Contains(v, ":\\") && !harmless(v)
}

// isNumeric reports whether v is made of digits and what is written between
// them in numbers, ratios and times.
func isNumeric(v string) bool { return strings.Trim(v, "0123456789.,:/%+-") == "" }

// isBasicAuth reports whether v is user:password in base64, which is what auth
// holds in a Docker configuration.
func isBasicAuth(v string) bool {
	v = v[:min(len(v), maxHarmlessLen/2)]
	if len(v) < 8 || len(v)%4 != 0 {
		return false
	}
	var buf [maxHarmlessLen / 2]byte
	n, err := base64.StdEncoding.Decode(buf[:], []byte(v))
	if err != nil {
		return false
	}
	colon := false
	for _, b := range buf[:n] {
		if b < ' ' || b > '~' {
			return false
		}
		colon = colon || b == ':'
	}
	return colon
}

// isCredential reports whether v looks made up for a machine or a careful
// person: eight characters or more, with letters and digits.
func isCredential(v string) bool {
	if isRandom(v, false) {
		return true
	}
	letter, digit := false, false
	for i := 0; i < min(len(v), maxHarmlessLen/2); i++ {
		switch c := v[i]; {
		case isDigit(c):
			digit = true
		case isAlpha(c):
			letter = true
		case c == '-' || c == '.' || c == ':' || c == '/' || isSpace(c):
			return false // a version, an object name, a path
		}
	}
	return len(v) >= 8 && letter && digit
}

// isRandom reports whether v looks generated: 12 characters or more, with
// letters and digits well mixed. Names of Kubernetes objects do not, though
// they can end in a few random characters. With strict it takes both cases
// and 20 characters.
func isRandom(v string, strict bool) bool {
	if len(v) < 12 || strict && len(v) < 20 {
		return false
	}
	var upper, lower, digit, sep bool
	turns, last := 0, byte(0)
	run := 0 // letters and digits since the last separator
	for i := 0; i < min(len(v), maxHarmlessLen/2); i++ {
		var kind byte
		switch c := v[i]; {
		case isUpper(c):
			upper, kind = true, 'a'
		case isLower(c):
			lower, kind = true, 'a'
		case isDigit(c):
			digit, kind = true, '1'
		case c == '=' && i+1 < len(v) && v[i+1] != '=':
			return false // another name and value
		case c == '+' || c == '=' || c == '_' || c == '~':
			continue
		case c == '-' || c == '.' || c == '/':
			sep, run = true, 0
			continue
		default:
			return false
		}
		run++
		if last != 0 && kind != last {
			turns++
		}
		last = kind
	}
	if !digit || !upper && !lower || turns < 3 && (len(v) < 20 || !isMixedCase(v)) {
		return false
	}
	return upper && lower || !strict && (!sep || run >= 32 || isUUID(v[max(0, len(v)-36):]))
}

func isUUID(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if v[i] != '-' {
				return false
			}
		} else if !isHex(v[i : i+1]) {
			return false
		}
	}
	return true
}

var sqlTypes = wordSet{"char", "varchar", "nvarchar", "varchar2", "binary", "varbinary", "text"}

// isCall reports whether the unquoted value is source code that gets the secret
// from elsewhere, such as os.Getenv("…"), or the type of a column.
func isCall(line string, at int) bool {
	i := at
	for i < len(line) && (isWord(line[i]) || line[i] == '.' || line[i] == ':' && strings.HasPrefix(line[i:min(len(line), i+2)], "::")) {
		if line[i] == ':' {
			i++
		}
		i++
	}
	if i+1 >= len(line) || i == at || isDigit(line[at]) {
		return false
	}
	if line[i] == '[' { // os.environ["DB_PASSWORD"]
		v, after, ok := quoted(line[:min(len(line), i+maxNameLen)], i+1)
		return ok && v.start < v.end && after < len(line) && line[after] == ']'
	}
	if line[i] != '(' {
		return false
	}
	for _, terraform := range []string{"var.", "local.", "data.", "module."} {
		if strings.HasPrefix(line[i+1:], terraform) {
			return true
		}
	}
	if line[at:i] == "getattr" {
		return true
	}
	return strings.IndexByte(`"')&`, line[i+1]) >= 0 || strings.IndexByte(line[at:i], '.') > 0 || sqlTypes.has(line[at:i])
}

// isExpression reports whether the unquoted value is a field or a variable in
// source code, such as cfg.Password.
func isExpression(line string, at, end int, f form) bool {
	i := at
	for i < end && (isWord(line[i]) || line[i] == '.') {
		i++
	}
	if i != end || isDigit(line[at]) || strings.IndexByte(line[at:end], '.') <= 0 {
		return false
	}
	if f == formAssign && line[at-1] == ' ' && strings.Count(line[at:end], ".") > 1 && strings.Trim(line[at:end], "._abcdefghijklmnopqrstuvwxyz") == "" {
		return true // password = random_password.db.result
	}
	c, _ := classify(line[at:end])
	return c == classStrong
}

// skipYAMLProperty skips the &anchor or !!type that can be before a value.
func skipYAMLProperty(line string, at int) int {
	if line[at] == '&' || strings.HasPrefix(line[at:], "!!") || strings.HasPrefix(line[at:], "!unsafe ") {
		if i := strings.IndexByte(line[at:min(len(line), at+64)], ' '); i > 1 {
			if i = skipHSpace(line, at+i); i < len(line) {
				return i
			}
		}
	}
	return at
}

// startsLine reports whether only indentation and list dashes are before i, as
// for a field in YAML.
func startsLine(line string, i int) bool {
	for i > 0 && (line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == '-') {
		i--
	}
	return i == 0 || i == 1 && line[0] == '+' // of a diff
}

// restOfValue extends an unquoted YAML value that ends at end to the rest of
// the line, unless that looks like something else.
func restOfValue(line string, end int) int {
	rest := line[end:]
	if i := strings.Index(rest, " #"); i >= 0 {
		rest = rest[:i]
	}
	rest = strings.TrimRight(rest, " \t\r")
	if strings.ContainsAny(rest, "=:{}[]\"'") {
		return end
	}
	return end + len(rest)
}

// isKeyName reports whether v, which is in lower case, can be the name of a key,
// as after secretKey: in an ExternalSecret. There the field often starts an item.
func isKeyName(v string) bool {
	c, _ := classify(v)
	return c != classNone || v == "username" || strings.ContainsAny(v, "-_")
}

// wholeWord returns the end of the word that goes on at end if it is the last one
// on the line, such as the rest of blue&x=river in YAML, and end otherwise.
func wholeWord(line string, end int) int {
	rest := strings.TrimRight(line[end:], " \t\r")
	if i := strings.Index(rest, " #"); i >= 0 {
		rest = strings.TrimRight(rest[:i], " \t")
	}
	rest = strings.TrimRight(rest, ",;:)]}>\"'`")
	if len(rest) > maxHarmlessLen || strings.ContainsAny(rest, " \t\\\x1b") {
		return end
	}
	return end + len(rest)
}

// isQuotedArgument reports whether the quote before start opens the argument of
// an option, as in docker run -e "PASSWORD=…", or of export. Then the value goes
// on after next, though not after & or ; in what may be a list, as in curl -d.
func isQuotedArgument(line string, start int, next byte) bool {
	if start < 4 || line[start-1] != '"' && line[start-1] != '\'' || next == line[start-1] || next == '}' {
		return false
	}
	before := line[max(0, start-maxNameLen) : start-1]
	if before[len(before)-1] == '=' {
		return strings.HasSuffix(before, " --env=")
	}
	if before[len(before)-1] != ' ' {
		return false
	}
	before = before[:len(before)-1]
	word := before[strings.LastIndexByte(before, ' ')+1:]
	return next == ' ' && isOption(word) || word == "-e" || word == "--env" || word == "export" ||
		strings.Contains(before[strings.LastIndexAny(before, ";&|")+1:], " set env ")
}

// restOfLine returns up to maxHarmlessLen of line[i:] without spaces at the end.
func restOfLine(line string, i int) string {
	return strings.TrimRight(line[i:min(len(line), i+maxHarmlessLen)], " \t\r")
}

// isUserFlag reports whether before ends with curl's -u, which takes user:password.
func isUserFlag(before string) bool {
	before = strings.TrimRight(before[max(0, len(before)-8):], `"' `)
	return strings.HasSuffix(before, " -u") || strings.HasSuffix(before, "--user")
}

// isComment reports whether a YAML comment starts at i.
func isComment(line string, i int) bool {
	return i > 0 && i < len(line) && line[i] == '#' && isSpace(line[i-1]) && (i+1 == len(line) || isSpace(line[i+1]))
}

func isLongFlag(name string) bool {
	return len(name) > 2 && name[0] == '-' && name[1] == '-' && name[2] != '-'
}
