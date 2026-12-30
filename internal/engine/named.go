package engine

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"slices"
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

func matchCredentialField(line string, from, at int, out []Finding) ([]Finding, int) {
	// The original detector already handles "secret", "token" and "sec=".
	// Avoid a second finding on those common names.
	switch lowerASCII(line[at]) {
	case 's', 't':
		if end := at + 3; end < len(line) && (isAlpha(line[end]) || line[end] == '=' && lowerASCII(line[at]) == 's') {
			return out, end
		}
	}
	return matchNamedValue(line, from, at, out)
}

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
	pw := c == classNone && endsInPw(line[start:end])
	if pw {
		c = classStrong
	}
	if c == classNone && hasSuffixFold(line[start:end], "sec") && isSecretAssignment(line[end:]) {
		c = classWeak
	}
	if c == classNone && compoundField(line[start:end]) {
		// Let the final anchor report the match once, even for sessionCookie.
		if !eqFold(line[at:end], "token") && !eqFold(line[at:end], "cookie") {
			return out, start
		}
		return compoundValue(line, name{start: start, end: end}, out), next
	}
	if c == classNone || c == classReference {
		return out, next
	}
	n := name{start: start, end: end, class: c, plural: plural}
	n.readQuote(line)
	if n.quote == 0 && n.readPhrase(line, from, ':') {
		c = n.class
	}
	n.unsure = pw

	if after, ok := n.pairValue(line); ok {
		if !c.maybe() {
			return out, next
		}
		n.inPair(line)
		if after == len(line) {
			// The value is on the next line.
			return append(out, Finding{Start: end, End: end, opens: opensPair}), next
		}
		out, resume, comma := n.hidePairValue(line, after, out, next)
		// {"name": "…", "oldValue": "…", "newValue": "…"}
		if comma > next && comma < len(line) && line[comma] == ',' {
			if i, ok := valueField(line, skipHSpace(line, comma+1)); ok {
				out, after, _ = n.hidePairValue(line, i, out, comma)
				if resume == comma {
					resume = after
				}
			}
		}
		return out, resume
	}
	if v, ok := n.said(line, from); ok {
		return append(out, Finding{Start: v.start, End: v.end}), v.end
	}
	f, val := n.separator(line)
	// A mid-line NAME= value normally counts as an empty assignment.
	// Leave assignments with a value to hideValue, including quoted tails.
	if f == formSpace || f == formNone || f == formColon || f == formAssign && val == end+1 {
		v, found := n.generatedLiteral(line)
		if found {
			out = append(out, Finding{Start: v.start, End: v.end})
		}
		if f == formColon && n.onlyCredential(line, val, v, found) {
			return out, next
		}
	}
	if c == classPass && f == formAssign && val == end+1 && start > 0 && line[start-1] == ';' && val < len(line) && strings.IndexByte("/$", line[val]) < 0 {
		c, n.class = classStrong, classStrong // Server=db;Uid=app;Pwd=…
	}
	if f == formNone || val >= len(line) || (f == formColon || f == formField) && isComment(line, val) {
		outer, after := n.outer()
		if startsLine(line, outer) && flagHidesValue(line[start:end], "") {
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
		if f == formColon || f == formField {
			if c >= classToken && startsLine(line, outer) {
				return append(out, Finding{Start: end, End: end, opens: opensValue}), next
			}
			if val == len(line) && passwordLabel(line, end) != noPassword {
				return append(out, Finding{Start: end, End: end, opens: opensPassword}), next
			}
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
	if f == formColon && isLogger(line, start, end, val) {
		return out, next // INFO:app.tokens:Refreshing 3 tokens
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
	original := n
	if !n.classifyValue(line, from, f, val) {
		return out, next
	}
	if outer, _ := n.outer(); line[val] == '[' && c >= classToken && (f == formColon || f == formField) && startsLine(line, outer) && isBlank(line[val+1:]) {
		return append(out, Finding{Start: end, End: end, opens: opensValue}), next
	}
	if line[val] == '[' && markerLen(line[val:]) == 0 {
		if c == classStrong || f == formAssign {
			return hideList(line, val, f, n, out, next)
		}
		if f == formField { // a list of tokens may be one of words
			n.weak = true
			return hideList(line, val, f, n, out, next)
		}
	}
	// Check the complete assignment before hideValue can probe a shortened line.
	if n.class.likely() && !n.unsure && !n.weak && !strings.HasSuffix(line[:n.start], "${") {
		field, rhs := line[n.start:n.end], line[val:]
		if len(line) <= maxHarmlessLen && (strings.HasPrefix(rhs, "process.env.") || strings.HasPrefix(rhs, "import.meta.env.")) {
			declaration := line
			if len(line) >= 2 && line[0] == '`' && line[len(line)-1] == '`' && !saysPassword(field) {
				declaration = line[1 : len(line)-1]
			}
			if f == formAssign && jsEnvDeclaration.MatchString(declaration) ||
				f == formColon && !saysPassword(field) && jsEnvProperty.MatchString(line) {
				return out, next
			}
		}
		switch f {
		case formAssign:
			if len(line) <= maxHarmlessLen && strings.HasPrefix(rhs, `"$`) {
				if v, ok := quotedShellValue(line, val); ok {
					if v.start < v.end {
						out = append(out, Finding{Start: v.start, End: v.end})
					}
					return out, next
				}
			}
			// A method call can put its arguments on the next line.
			if len(line) <= maxHarmlessLen && strings.HasSuffix(rhs, "(") && !saysPassword(field) &&
				openMethodAssignment.MatchString(line) {
				return out, next
			}
			if isExampleAssignment(field, rhs) || isTerraformReference(line, field, rhs) || isPHPReference(line, n, val) {
				return out, next
			}
		case formColon, formField:
			// A comma before the value indicates a function default.
			if (rhs[0] == '"' || rhs[0] == '\'') && strings.HasSuffix(strings.TrimRight(line[n.end:val], " \t"), ":") && isExampleAssignment(field, rhs) {
				return out, next
			}
		}
	}
	before := len(out)
	out, next = hideValue(line, val, f, n, out, next)
	// Keep the normal resume position. A name inside the fallback can
	// protect a second value beyond the closing quote.
	if f == formAssign || f == formColon || f == formField {
		out, _ = original.hideFallback(line, from, val, f, out, before)
	}
	return out, next
}

// classifyValue applies the field's confidence rules at a particular value.
func (n *name) classifyValue(line string, from int, f form, val int) bool {
	if !n.holdsSecret(line, f, val) {
		// "API key: …": the words before it complete the name.
		if n.quote == 0 && f != formFlag && (f != formSpace || isAlpha(line[n.start])) && n.joined(line, from) {
			n.unsure = true
			if n.weak = f == formSpace; n.weak {
				n.class = classToken
			}
		} else if f != formSpace {
			n.unsure = true
			n.weak = true
			n.env = n.start < n.end-4 && isAllUpperName(line[n.start:n.end])
		} else {
			return false
		}
	}
	return true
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
		// After a nested element the index must revisit this part of
		// the list. Bound that lookahead for scalar elements as well.
		if n.explicit && n.unsure && i >= at+maxHarmlessLen {
			return out, next
		}
		if n.explicit && f == formField && i < len(line) && (line[i] == '{' || line[i] == '[' && markerLen(line[i:]) == 0) {
			// Only direct scalar elements inherit a configured field name.
			// The same name may occur inside the container. Let the index
			// visit it and bound the work we could repeat there.
			n.unsure = true
			limit := min(len(line), at+maxHarmlessLen)
			if i >= limit {
				return out, next
			}
			i = skipHSpace(line, containerEnd(line[:limit], i))
			if i >= limit || line[i] != ',' {
				return out, next
			}
			i++
			continue
		}
		if i < len(line) && line[i] == '{' {
			return out, next // "passwords": [{"id": 1}]
		}
		v, after, ok := quoted(line, i)
		onlyMarkers := false
		if !ok {
			// A marker's closing bracket doesn't end the list. Include
			// any attached suffix in the value, stopping at the next item.
			after = i + markerLen(line[i:])
			onlyMarkers = after > i
			for (bare || n.explicit) && after < len(line) && line[after] != ',' && line[after] != ']' && (n.explicit || !isSpace(line[after])) {
				if line[after] == '[' {
					if size := markerLen(line[after:]); size > 0 {
						after += size
						continue
					}
				}
				if !isSpace(line[after]) {
					onlyMarkers = false
				}
				after++
			}
			v = span{i, after}
			if n.explicit {
				// Explicit YAML values and bracketed headers can contain spaces.
				v.end = i + len(strings.TrimRight(line[i:after], " \t\r"))
			} else if s := line[i:after]; !IsMarker(s) {
				if i == after || !glued && after < len(line) && isSpace(line[after]) {
					return out, next // [press enter]
				}
				if f == formField && !glued && !isJSONNumber(s) && s != "null" {
					return out, next
				}
			}
		}
		s := line[v.start:v.end]
		hide := s != "" && !n.explicit && !n.keeps(s, f)
		if n.explicit {
			hide = !IsMarker(s) && (ok || f != formField || s != "null" && s != "true" && s != "false")
		}
		if s != "" && hide && !onlyMarkers {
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
		} else if i == after || !glued || n.explicit && n.unsure {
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
	long     bool
	explicit bool // include short and harmless-looking strings in a configured list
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
func (n *name) readPhrase(line string, from int, after byte) bool {
	k := countBackslashesForward(line, n.end)
	i := n.end + k
	if n.start == 0 || line[n.start-1] != ' ' || i+1 >= len(line) || line[i] != '"' || line[i+1] != after {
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
	if line[i] == '[' && i > end && n.quote == 0 && markerLen(line[i:]) == 0 {
		// aws configure asks: AWS Secret Access Key [None]: …
		if j := strings.Index(line[i:min(len(line), i+64)], "]:"); j >= 0 {
			return formColon, skipHSpace(line, i+j+2)
		}
	}
	if strings.HasPrefix(line[i:], "：") { // as Chinese and Japanese text has it
		return formColon, skipHSpace(line, i+len("："))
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
		case line[i] == ',' && givesDefault(line[max(0, start-maxPrefix):start]):
			if val := skipHSpace(line, i+1); val < len(line) && (line[val] == '"' || line[val] == '\'') {
				return formField, val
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
			val > i+1 && startsMessage(line, start) && isOneValue(restOfLine(line, val))) {
			return formAssign, val
		}
		return formAssign, i + 1
	case op > 0:
		return formAssign, skipHSpace(line, i+op)
	case i == end && isEnvWithEquals(line, start, end):
		return formAssign, end + countEquals(line[end:])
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

// isEnvWithEquals reports whether the name is that of an environment variable
// whose value starts with =, as env and docker inspect print it: DB_PASSWORD==x.
// In code == compares, so the name must be the first thing on its line, not
// indented, or in a string in a list, and the value the rest of that and look
// like a password.
func isEnvWithEquals(line string, start, end int) bool {
	if !strings.HasPrefix(line[end:], "==") || !isAllUpperName(line[start:end]) {
		return false
	}
	var rest string // after the name
	if before := line[:start]; before != "" && before != "export " && !(strings.HasSuffix(before, "- ") && startsLine(line, start)) {
		quote := before[len(before)-1]
		if quote != '"' && quote != '\'' {
			return false
		}
		before = strings.TrimRight(strings.TrimRight(before[:len(before)-1], "\\"), " \t")
		i := strings.IndexByte(line[end:], quote)
		if i < 0 || !startsLine(line, len(before)) && before[len(before)-1] != '[' && before[len(before)-1] != ',' ||
			end+i+1 < len(line) && strings.IndexByte(",] \t\r", line[end+i+1]) < 0 {
			return false
		}
		rest = strings.TrimRight(line[end:end+i], "\\")
	} else {
		rest = strings.TrimRight(line[end:], " \t\r")
	}
	v := strings.TrimLeft(rest, "=")
	if len(v) > 128 || !isCredential(v) || isAllUpperName(v) {
		return false
	}
	for i := range len(v) {
		// Nothing that could end another name in it, whose value comes after
		// this, and no _, as in the names of variables: "TOKEN==token_v2".
		if !isAlnum(v[i]) && strings.IndexByte("+~!@$%^*?", v[i]) < 0 {
			return false
		}
	}
	return true
}

func countEquals(s string) int {
	return len(s) - len(strings.TrimLeft(s, "="))
}

// endsInPw reports whether name is pw or ends in it as smtpPw does. It can also
// be a PrintWriter or a pulse width, so the value must look like a password.
func endsInPw(name string) bool {
	i := len(name) - len("pw")
	return i >= 0 && eqFold(name[i:], "pw") && (i == 0 || !isAlnum(name[i-1]) || isUpper(name[i]) && !isUpper(name[i-1]))
}

// isPasswordName reports whether name ends in a word for password.
func isPasswordName(name string) bool {
	return slices.ContainsFunc([]string{"password", "passwd", "pwd", "pass", "passphrase", "pw"}, func(w string) bool { return hasSuffixFold(name, w) })
}

// startsMessage reports whether only indentation, or the level and the name of a
// logger as in INFO:app.auth:, is before i.
func startsMessage(line string, i int) bool {
	return startsLine(line, i) || i <= maxHarmlessLen && line[i-1] == ':' && strings.IndexAny(line[:i], " \t=") < 0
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
		if n.class == classToken { // token 4283fefc…
			n.unsure, n.weak = true, true
			return true
		}
		return n.class == classStrong
	case n.class == classStrong:
		return true
	case f == formFlag || f == formElement:
		return n.class.likely()
	case f == formColon && n.class == classToken && (strings.HasPrefix(line[val:], "***") || strings.HasPrefix(line[val:], "•••")):
		// Keep partially masked tokens protected unless the label and
		// complete value identify a preview.
		return true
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

// said reports whether the name is in a sentence such as "my password is
// hunter2", and returns the value. Most such sentences say something else about
// it, so the value must have digits, and not be a measure or an algorithm.
func (n *name) said(line string, from int) (v span, ok bool) {
	if n.quote != 0 || !n.class.maybe() || len(line)-n.end < len(" is 1234") {
		return v, false
	}
	if c := line[n.end]; c != ' ' {
		if (c == '*' || c == ':') && eqFold(line[n.start:n.end], "password") {
			return n.markdownPassword(line)
		}
		return v, false
	}
	verb := line[n.end+1:]
	if !hasPrefixFold(verb, "is ") && !hasPrefixFold(verb, "is: ") && !hasPrefixFold(verb, "was ") {
		return v, false
	}
	v.start = n.end + 1 + strings.IndexByte(verb, ' ') + 1
	if n.class == classPass && !hasSuffixFold(line[:n.start], "my ") {
		return v, false // the first pass was 100000 rows
	}
	line = line[:min(len(line), v.start+maxHarmlessLen)]
	k := countBackslashesForward(line, v.start)
	q := v.start + k
	inQuotes := q < len(line) && (line[q] == '"' || line[q] == '\'' || line[q] == '`')
	if inQuotes {
		v.start = q + 1
	}
	for v.end = v.start; v.end < len(line) && !isSpace(line[v.end]) && strings.IndexByte("\"'`\\<>", line[v.end]) < 0; v.end++ {
	}
	word := line[v.start:v.end]
	if inQuotes {
		if line[q] == '`' {
			if v.end = v.start + strings.IndexAny(line[v.start:], "`\""); v.end < v.start || line[v.end] != '`' {
				return v, false // the end of a JSON string comes first
			}
		} else {
			v.end, _ = scanQuoted(line, v.start, line[q], k)
		}
		if v.end <= v.start || v.end >= len(line) {
			return v, false // an apostrophe, or a text of its own
		}
	} else {
		if word = strings.TrimRight(word, ".,;:!?)"); n.class == classCode {
			word = line[v.start:codeEnd(line, v.start)]
		}
		v.end = v.start + len(word)
	}
	if len(word) > maxHarmlessLen || harmless(word) {
		return v, false
	}
	switch {
	case n.class == classCode:
		return v, isCode(word)
	case n.class != classStrong && n.class != classPass:
		return v, (n.class == classToken || n.joined(line, from)) && isRandom(word, false)
	default:
		return v, prosePassword(word, inQuotes)
	}
}

func prosePassword(word string, inQuotes bool) bool {
	if len(word) < 6 || strings.IndexAny(word, "./:=") >= 0 || !inQuotes && strings.IndexByte(word, '-') >= 0 {
		return false
	}
	has := contentOf(word)
	return isDigits(word) || has.digit && (has.lower || has.upper) && !isMeasure(word) && !isAlgorithm(word)
}

// markdownPassword recognizes a single password on a line with a bold label
// or value. Leave the stars and any inline code delimiters in place.
func (n *name) markdownPassword(line string) (v span, ok bool) {
	i := n.end
	label := strings.HasSuffix(line[:n.start], "**")
	if label && (strings.HasPrefix(line[i:], ":**") || strings.HasPrefix(line[i:], "**:")) {
		i += 3
	} else if !label && line[i] == ':' {
		i++
	} else {
		return v, false
	}
	at := skipHSpace(line, i)
	if at == i {
		return v, false
	}
	close := ""
	if strings.HasPrefix(line[at:], "**") {
		close = "**"
	} else if !label {
		return v, false
	} else if strings.HasPrefix(line[at:], "`") {
		close = "`"
	}
	v.start = at + len(close)
	// Go's JSON encoder writes & as \u0026. Check the decoded word
	// so the escape itself cannot supply the required digit.
	size, letter, digit := 0, false, false
	v.end = v.start
	for v.end < len(line) && !isSpace(line[v.end]) {
		c := line[v.end]
		if c == '\\' {
			j := v.end + countBackslashesForward(line, v.end)
			if !isEscapedAmpersand(line, j) {
				break
			}
			c = '&'
			v.end = j + 4
		} else if strings.IndexByte("*`\"'<>[]{}", c) >= 0 {
			break
		}
		if size == maxHarmlessLen {
			return v, false
		}
		letter = letter || isAlpha(c)
		digit = digit || isDigit(c)
		size++
		v.end++
	}
	if size < 6 || !letter || !digit || !strings.HasPrefix(line[v.end:], close) {
		return v, false
	}
	after := v.end + len(close)
	end := skipHSpace(line, after)
	// Accept a parenthetical note or the end of a quoted YAML/JSON
	// string, including a string nested in another JSON string.
	if end < len(line) && !(end > after && line[end] == '(') {
		q := end + countBackslashesForward(line, end)
		quoted := q < len(line) && (line[q] == '"' || line[q] == '\'') && endsString(line, q+1)
		if !quoted && !(q > end && isEscapedDelimiter(line, q)) {
			return v, false
		}
	}
	// Ignore punctuation when checking for (sha256) or 12chars,
	// but keep it inside the mask if it belongs to the password.
	word := strings.Trim(line[v.start:v.end], "(),;!?")
	return v, !isDigits(word) && !eqFold(word, "1password") && !harmless(word) && prosePassword(word, false)
}

// isMeasure reports whether v is a number with its unit, such as 1400ms.
func isMeasure(v string) bool {
	unit := strings.TrimLeft(v, "0123456789")
	return len(unit) < len(v) && (len(unit) <= 5 && isLowerWords(unit) || slices.ContainsFunc(units, func(u string) bool { return eqFold(unit, u) }))
}

var units = []string{"bit", "bits", "byte", "bytes", "char", "chars", "KB", "MB", "GB", "KiB", "MiB", "GiB"}

// isAlgorithm reports whether v is what is said of passwords and keys: "the
// password is sha256 hashed".
func isAlgorithm(v string) bool {
	return slices.ContainsFunc(algorithms, func(a string) bool { return hasPrefixFold(v, a) })
}

var algorithms = []string{"base64", "base32", "base58", "sha256", "sha512", "sha384", "argon2", "pbkdf2", "aes128", "aes256", "rsa2048", "rsa4096", "ed25519", "oauth2", "ntlmv2", "pkcs12", "utf16", "utf32"}

// givesDefault reports whether before ends in a call that takes a name and its
// value or default, as define('DB_PASSWORD', '…') in PHP or os.getenv("KEY", "…").
func givesDefault(before string) bool {
	f, ok := strings.CutSuffix(strings.TrimRight(before, " "), "(")
	if !ok {
		return false
	}
	for _, name := range []string{"define", "getenv", "setenv", "environ.get", "env.get", "envordefault", "envwithdefault"} {
		if hasSuffixFold(f, name) {
			return true
		}
	}
	return strings.HasSuffix(f, "env") && (f == "env" || !isAlnum(f[len(f)-4]))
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
	i, quote := start, n.quote
	if i > 0 && line[i-1] == '/' && n.quote == 0 { // "/app/prod/DB_PASSWORD", of AWS Systems Manager
		for i > 0 && n.start-i < maxNameLen && (line[i-1] == '/' || isNameByte(line[i-1])) {
			i--
		}
		if i > 0 && end < len(line) && line[i-1] == line[end] && (line[end] == '"' || line[end] == '\'') {
			quote = line[end]
			i, end = i-1, end+1
		}
	}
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
	n.quote = quote
	i = skipHSpace(line, end)
	nested := i+1 < len(line) && line[i] == '}' && line[i+1] == ','
	if nested {
		i++ // {"variable": {"name": "DB_PASSWORD"}, "value": "…"}
	}
	if i < len(line) && line[i] == ',' {
		i = skipHSpace(line, i+1)
	}
	if i == len(line) || line[i:] == "\r" || i > end && line[i] == '#' {
		return len(line), true
	}
	if j := skipTypeField(line, i); j > i { // {"Name": "…", "Type": "SecureString", "Value": "…"}
		i = j
	}
	val, ok := valueField(line, i)
	if nested && ok && line[val] != '"' && line[val] != '\\' { // {"metric": {"name": "password"}, "value": 42}
		return 0, false
	}
	return val, ok
}

// skipTypeField returns where the field after "type": "…", begins, if that is
// what is at i in JSON, or i.
func skipTypeField(line string, i int) int {
	j := i + countBackslashesForward(line, i)
	if j+6 >= len(line) || line[j] != '"' || !hasPrefixFold(line[j+1:], "type") {
		return i
	}
	rest := line[j+5 : min(len(line), j+5+maxHarmlessLen/2)]
	comma := strings.IndexByte(rest, ',')
	if comma < 0 || strings.IndexAny(rest[:comma], "{}[]") >= 0 {
		return i
	}
	return skipHSpace(line, j+5+comma+1)
}

// pairValueName also covers newValue and attribute_value.
func pairValueName(k string) bool {
	if len(k) > maxPrefix || !hasSuffixFold(k, "value") || eqFold(k, "minvalue") || eqFold(k, "maxvalue") {
		return false
	}
	for i := 0; i < len(k)-len("value"); i++ {
		if !isWord(k[i]) {
			return false
		}
	}
	return true
}

// valueField returns where the value starts if line[i:] is value: … or
// "value": … or value=….
func valueField(line string, i int) (int, bool) {
	i += countBackslashesForward(line, i)
	if i < len(line) && (line[i] == '"' || line[i] == '\'') {
		i++
	}
	start := i // newValue and attribute_value will do as well
	for i < len(line) && i-start < maxPrefix && isWord(line[i]) {
		i++
	}
	if !pairValueName(line[start:i]) {
		return 0, false
	}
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

// closesMessage reports whether the quote at line[q], after k backslashes, ends
// the string that the name is in, as in {"msg":"Enter password:","id":7}.
func closesMessage(line string, q, k int) bool {
	from := max(0, q-k-4096)
	p := from + strings.LastIndexByte(line[from:q-k], line[q])
	if p < from || backslashes(line, p) != k {
		return false
	}
	p -= k
	for p > 0 && line[p-1] == ' ' {
		p--
	}
	if p == 0 || strings.IndexByte(":,[{=", line[p-1]) < 0 {
		return false
	}
	after := skipHSpace(line, q+1)
	return after == len(line) || strings.IndexByte(",}]", line[after]) >= 0 || line[p-1] == '=' && after > q+1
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
		if f != formPair && n.quote == 0 && closesMessage(line, q, k) {
			return out, next
		}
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
		public := end < after && n.publicValue(line, f, line[start:end], after)
		if end < after { // the quote ends on this line
			start, end = inDefault(line, start, end)
		}
		v := line[start:end]
		// Terraform shows a change as "old" -> "new".
		if i := skipHSpace(line, after); f == formAssign && (public || IsMarker(v) || len(v) <= maxHarmlessLen && isMask(v)) && strings.HasPrefix(line[i:], `-> "`) {
			return hideValue(line, i+3, f, n, out, after)
		}
		if k == 0 && len(v) <= maxHarmlessLen && (v == "" || isTemplate(v)) && !n.weak && (f == formAssign || f == formFlag) {
			if tail := wordTail(line, after); tail-after >= 4 {
				return append(out, Finding{Start: after, End: tail}), tail // "$USER"hunter2
			}
		}
		if public || v == "" || IsMarker(v) || isEncrypted(v) {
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
		if end == at && at+2 < len(line) && line[at] == '\\' {
			// password=\reallysecret123: what looks like the end of a line may
			// be the start of the value.
			if e := scanUnquoted(line, at+2); isCredential(line[at+1:e]) && !strings.ContainsAny(line[at+1:e], "=:") {
				end = e
			}
		}
		if end > at+1 && line[end-1] == '.' && line[end-2] != '.' && (end == len(line) || isSpace(line[end])) {
			end-- // the end of a sentence
		}
		if f == formSpace && end > at && line[end-1] == ':' {
			end-- // token 4283fefc…: rejected
		}
	}
	if end <= at {
		return out, next
	}
	if f == formPair && startsLine(line, n.start) {
		end = restOfValue(line, end)
	}
	if v := line[at:end]; IsMarker(v) || isEncrypted(v) {
		return out, end
	}
	// Bound the declaration and call, not the whole line. Redacting a
	// fallback can change the length of the line on a second pass.
	if f == formAssign && at <= maxHarmlessLen {
		v := line[at:end]
		if (v == "await" || v == "new") && jsDeclaration.MatchString(line[:at]) &&
			jsKeywordCall.MatchString(line[at:min(len(line), at+maxHarmlessLen/2)]) {
			// Keep the opening parenthesis within isRandom's lookahead.
			return out, end
		}
		if end < len(line) && line[end] == ')' && len(v) < maxHarmlessLen/2 && strings.Contains(v, "(") &&
			jsDeclaration.MatchString(line[:at]) && isReferenceCall(line[at:], end+1-at) {
			return out, next
		}
	}
	rawStart := at
	at, end = inDefault(line, at, end)
	v := line[at:end]
	if f == formSpace && n.weak && strings.HasPrefix(v, "0x") { // unexpected token 0x7FFF…
		return out, end
	}
	if !n.weak && (f == formAssign || f == formFlag) && len(v) <= maxHarmlessLen+idSize {
		if i := strings.LastIndexByte(v, '['); i > 0 && i <= maxHarmlessLen && IsMarker(v[i:]) && isTemplate(v[:i]) {
			return out, end
		}
		if len(v) <= maxHarmlessLen && isTemplate(v) {
			if tail := wordTail(line, end); tail-end >= 4 {
				return append(out, Finding{Start: end, End: tail}), tail // ${USER}"hunter2"
			}
		}
	}
	if f == formColon && line[n.start:n.end] == "passwd" && startsLine(line, n.start) && isNameService(line[at:]) {
		return out, next
	}
	if (f == formAssign && isVariable(line, at, end, n) || f == formColon && isKeyPage(line, at, end)) && !saysPassword(line[n.start:n.end]) {
		return out, next
	}
	if n.keeps(v, f) || isExpression(line, at, end, f, n.class) || f == formColon && line[n.start:n.end] == "secretKey" && isLowerWords(v) && (isKeyName(v) || strings.HasSuffix(line[:n.start], "- ")) {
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
	// Check the whole scalar, including any words after the first in YAML.
	if at == rawStart && n.publicValue(line, f, line[at:end], end) {
		return out, end // a paired newValue can follow a public oldValue
	}
	if (f == formField || f == formPair && n.quote != 0) && isJSONNumber(v) && (end == len(line) || isJSONDelim(line[end])) {
		return append(out, Finding{Start: at, End: end, with: quotedMarker(n.quote, n.escape), hasWith: true}), end
	}
	out = append(out, Finding{Start: at, End: end})
	if start := end + 1; n.class == classStrong && (f == formColon || f == formAssign) && start < len(line) && line[end] == ' ' && isAuthScheme(v) {
		// token: QBox …, with a scheme that is not known. After a password, it
		// would be the id of a request.
		if stop := scanHeaderCred(line, start); !isPasswordName(line[n.start:n.end]) && isGenerated(line[start:stop]) {
			return append(out, Finding{Start: start, End: stop}), stop
		}
	}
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
	if n.weak && !n.class.fitsValue(v, n.env) || n.unsure && !n.weak && !isCredential(v) && !n.class.fits(v) {
		return true
	}
	if len(v) > maxHarmlessLen {
		return false
	}
	return n.plural && isPlainNumber(v) || f == formFlag && flagProseWords.has(v) || n.class == classToken && isPublicToken(v) || harmless(v)
}

// isPublicToken reports whether v, beside the bare name token, is another kind
// of token: the address of one on Ethereum, or a window on Android, as in
// token=Token{a64f992 ActivityRecord{…}}.
func isPublicToken(v string) bool {
	if address, ok := strings.CutPrefix(v, "0x"); ok {
		return len(address) == 40 && isHex(address)
	}
	window, ok := strings.CutPrefix(v, "Token{")
	return ok && 0 < len(window) && len(window) <= 8 && isHex(window)
}

// Only the general weak names and one-time codes use the more permissive
// environment check. Abbreviations and OAuth codes keep their own constraints.
func (c class) fitsValue(v string, env bool) bool {
	return c.fits(v) || env && (c == classCode || c >= classWeak) && isGenerated(v)
}

// fits reports whether v, beside a name that only may hold a secret, can hardly
// be anything else.
func (c class) fits(v string) bool {
	switch {
	case c == classFernet && fernetKey(v):
		return true
	case c == classDeviceCode:
		return len(v) >= 20 && isGenerated(v)
	case c == classVerifier:
		// RFC 7636 section 4.1 permits letters alone. No digit or case mix required.
		if len(v) < 43 {
			return false
		}
		for i := 0; i < min(len(v), 128); i++ {
			if !isBase64URL(v[i]) && v[i] != '.' && v[i] != '~' {
				return false
			}
		}
		return !harmless(v)
	case c == classAbbrev:
		return len(v) >= minAbbrevLen && !isHex(v) && !isUUID(v) && isRandom(v, true)
	case c == classPass:
		return isPassword(v)
	case c == classCode:
		return isCode(v)
	}
	return isRandom(v, c < classSecret) || isBasicAuth(v) || c == classToken && isBootstrapToken(v)
}

// isCode reports whether v is a one-time code: 4 to 8 digits, maybe in halves.
func isCode(v string) bool {
	a, b, halves := strings.Cut(v, "-")
	if !halves {
		a, b, halves = strings.Cut(v, " ")
	}
	return len(v) >= 4 && len(a)+len(b) <= 8 && isDigits(a) && (!halves || len(a) == len(b) && isDigits(b))
}

// codeEnd returns the end of the digits at i, which may be in two halves such
// as 123-456 or 123 456.
func codeEnd(line string, i int) int {
	start := i
	for i < len(line) && isDigit(line[i]) {
		i++
	}
	if half := i + 1 + i - start; half <= len(line) && i > start && (line[i] == '-' || line[i] == ' ') && isDigits(line[i+1:half]) && (half == len(line) || !isDigit(line[half])) {
		return half
	}
	return i
}

func isDigits(v string) bool { return v != "" && strings.Trim(v, "0123456789") == "" }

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
	if isGenerated(v) {
		return true
	}
	for _, unit := range []string{"ns", "us", "ms", "s"} { // pw=12345678ns, the width of a pulse
		if n, ok := strings.CutSuffix(v, unit); ok && isJSONNumber(n) {
			return false
		}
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
	return upper && lower && !isObjectPath(v) || !strict && (!sep || run >= 32 || isUUID(v[max(0, len(v)-36):]))
}

// isObjectPath reports whether v is a path of names and kinds, such as
// argocd/Application/checkout-v2-pr-123: each part is in lower case, or words
// that start with a capital letter and have no digits.
func isObjectPath(v string) bool {
	if !strings.Contains(v, "/") {
		return false
	}
	for part := range strings.SplitSeq(v, "/") {
		name, kind := true, len(part) > 1 && isUpper(part[0])
		for i := 0; i < len(part); i++ {
			name = name && !isUpper(part[i])
			kind = kind && (isLower(part[i]) || isUpper(part[i]) && i+1 < len(part) && isLower(part[i+1]))
		}
		if !name && !kind {
			return false
		}
	}
	return true
}

const minAbbrevLen = 32

// A name ending in "sec" can mean secret or seconds. Only treat it as
// a hint in an assignment with a long, random-looking value. Inspect a
// bounded prefix here and let hideValue handle the full value and quotes.
func isSecretAssignment(rest string) bool {
	if len(rest) <= minAbbrevLen || rest[0] != '=' {
		return false
	}
	rhs := rest[1:min(len(rest), 1+maxHarmlessLen)]
	value, _, ok := quoted(rhs, 0)
	if !ok {
		value.end = scanUnquoted(rhs, 0)
	}
	start, end := inDefault(rhs, value.start, value.end)
	v := rhs[start:end]
	return classAbbrev.fits(v)
}

// isGenerated reports whether v, in an environment variable that may hold a
// secret, looks like one: random characters, or an id and a secret as in id:secret.
func isGenerated(v string) bool {
	id, secret, ok := strings.Cut(v[:min(len(v), maxHarmlessLen/2)], ":")
	return isRandom(v, false) || ok && isRandom(id, false) && isRandom(secret, false)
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
func isExpression(line string, at, end int, f form, field class) bool {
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
	v := line[at:end]
	// Only the compound-field fallback passes classNone. Keep its own
	// dotted lookups without exempting them in password fields.
	if field == classNone && f == formAssign && at > 0 && line[at-1] == ' ' && compoundField(v) {
		return true
	}
	c, _ := classify(v)
	return c == classStrong || field == classVerifier && c == classVerifier && (strings.HasPrefix(v, "this.") || strings.HasPrefix(v, "self."))
}

// isLogger reports whether line[start:end] is the dotted name of a logger, as
// Python prints it by default, and a message and not a value is at val.
func isLogger(line string, start, end, val int) bool {
	level, ok := strings.CutSuffix(line[:min(start, len("CRITICAL:"))], ":")
	if !ok || len(level)+1 != start || !logLevels.has(level) || line[val-1] != ':' ||
		strings.IndexByte(line[start:end], '.') < 0 || saysPassword(line[start:end]) {
		return false
	}
	// A word that is no scheme and no key, and after it no credential.
	first, rest, _ := strings.Cut(line[val:min(len(line), val+maxHarmlessLen)], " ")
	second, _, _ := strings.Cut(rest, " ")
	return len(first) > 1 && isAlpha(first[0]) && isLowerWords(first[1:]) && (isLowerWords(second) || len(second) < 8 && isDigits(second))
}

var logLevels = wordSet{"debug", "info", "warning", "error", "critical"}

// saysPassword reports whether there is a word for password anywhere in name, as
// in DB_PASSWORD_PROD. People choose passwords, so they can look like anything.
func saysPassword(name string) bool {
	for i := range name {
		if rest := name[i:]; hasPrefixFold(rest, "pass") || hasPrefixFold(rest, "pw") || hasPrefixFold(rest, "psw") || hasPrefixFold(rest, "phrase") {
			return true
		}
	}
	return false
}

var peerKeyLabel = regexp.MustCompile(`^[A-Z]+([-_][a-zA-Z0-9]+){2,}[-_]PUB(LIC)?$`)
var stripeField = regexp.MustCompile(`(?i)^stripe[_-]?(?:pub(?:lishable)?[_-]?)?key$`)
var stripePublishable = regexp.MustCompile(`^pk_(?:live|test)_[A-Za-z0-9]{24,}$`)
var previewField = regexp.MustCompile(`(?i)^(?:masked|preview)[_-]?(?:token|api[_-]?key)$`)
var maskedPreview = regexp.MustCompile(`^(?:\*{8,}|•{8,})[A-Za-z0-9]{4}$`)
var flutterwavePublicKey = regexp.MustCompile(`^FLWPUBK(_TEST)?-[0-9a-fA-F]{32}-X$`)

func (n name) publicValue(line string, f form, v string, after int) bool {
	if f != formAssign && f != formColon && f != formField && f != formPair {
		return false
	}
	if strings.HasSuffix(line[:n.start], "${") {
		return false // the name in a standalone shell default
	}
	if after < len(line) && !isSpace(line[after]) && strings.IndexByte(",;}]", line[after]) < 0 {
		return false
	}
	// An Account SID identifies a Twilio account. A plain sid can be a cookie.
	if f == formColon && eqFold(line[n.start:n.end], "sid") && n.start >= len("account ") &&
		hasSuffixFold(line[:n.start], "account ") && startsAt(line, n.start-len("account ")) {
		return len(v) == 34 && strings.HasPrefix(v, "AC") && isHex(v[2:])
	}
	return isPublicValue(line[n.start:n.end], v)
}

// Only keep public identifiers and previews in the corresponding assignment. The same string
// used as a password or as the default in a shell expansion is still hidden.
func isPublicValue(name, v string) bool {
	if len(v) > maxHarmlessLen {
		return false
	}
	if strings.HasPrefix(v, "pk_") {
		return stripeField.MatchString(name) && stripePublishable.MatchString(v)
	}
	if strings.HasPrefix(v, "********") || strings.HasPrefix(v, "••••••••") {
		return previewField.MatchString(name) && maskedPreview.MatchString(v)
	}
	if eqFold(name, "peerkey") {
		return peerKeyLabel.MatchString(v)
	}
	return strings.HasPrefix(v, "FLWPUBK") && (eqFold(name, "api_key") || eqFold(name, "apikey") || eqFold(name, "api-key")) && flutterwavePublicKey.MatchString(v)
}

// Only consider one literal after a JS environment lookup, call or PHP lookup.
// Keep this separate from hideValue, which can run on a truncated prefix.
const jsLookup = `(?:process\.env|import\.meta\.env)\.[A-Za-z_]\w*!?`
const jsPath = `[A-Za-z_]\w*(?:\??\.[A-Za-z_]\w*)*`
const jsKeyword = `(?:await|new)[ \t]+`
const jsArg = `(?:` + jsPath + `|[0-9]+|"[\w./:-]+"|'[\w./:-]+')`
const jsCall = `(?:` + jsKeyword + `)?` + jsPath + `\([ \t]*(?:` + jsArg + `(?:[ \t]*,[ \t]*` + jsArg + `)*)?[ \t]*\)`
const jsFallback = `(?:` + jsLookup + `|` + jsCall + `)[ \t]*(?:\|\||\?\?)`
const phpFallback = `\$[A-Za-z_]\w*(?:->[A-Za-z_]\w*|\['[A-Za-z_]\w*'\]|\["[A-Za-z_]\w*"\])[ \t]*\?\?`

var fallbackStart = regexp.MustCompile(`^(?:` + jsFallback + `|` + phpFallback + `)[ \t]*["']`)

// A sibling field follows the whole expression. Keep the original resume
// position for names inside the expression, just as for an assignment.
func (n name) hidePairValue(line string, at int, out []Finding, next int) ([]Finding, int, int) {
	before := len(out)
	out, resume := hideValue(line, at, formPair, n, out, next)
	out, after := n.hideFallback(line, 0, at, formPair, out, before)
	if after > resume {
		return out, resume, skipHSpace(line, after)
	}
	return out, resume, resume
}

// hideFallback also returns the end of a complete fallback, if present.
func (n name) hideFallback(line string, from, val int, f form, out []Finding, before int) ([]Finding, int) {
	limit := min(len(line), val+maxHarmlessLen)
	val = skipHSpace(line[:limit], val)
	rhs := line[val:limit]
	if len(rhs) == 0 || rhs[0] != '$' && !isAlpha(rhs[0]) && rhs[0] != '_' {
		return out, 0
	}
	if rhs[0] != '$' && !strings.HasPrefix(rhs, "process.env.") && !strings.HasPrefix(rhs, "import.meta.env.") && !strings.Contains(rhs, ")") {
		return out, 0
	}
	if !strings.Contains(rhs, "||") && !strings.Contains(rhs, "??") {
		return out, 0
	}
	prefix := fallbackStart.FindString(rhs)
	if prefix == "" {
		return out, 0
	}
	start := val + len(prefix)
	end, after := scanQuoted(line, start, line[start-1], 0)
	plain := end < after && !strings.Contains(line[start:end], "\\")
	// The unquoted value scan can end inside $cfg['key'] or inside
	// the fallback in X||'two words'. Finish the part it already hid.
	for i := before; i < len(out); i++ {
		m := &out[i]
		if plain && m.Start <= val && m.End >= start {
			m.End = max(m.End, after)
			return out, after
		}
		// An attached operator would turn the marker into a new value
		// on a second pass. Finish a masked call or PHP lookup, then
		// include everything attached up to the next space.
		if m.Start != val || m.End <= val {
			continue
		}
		tail := val
		if m.End < start && line[m.End] == ')' {
			tail = m.End + 1
		} else if rhs[0] != '$' {
			continue
		}
		if space := strings.IndexAny(line[tail:start], " \t"); space >= 0 {
			m.End = max(m.End, tail+space)
		} else if plain {
			m.End = max(m.End, wordTail(line, after))
			return out, m.End
		}
	}
	if !plain {
		return out, 0
	}
	if end == start {
		return out, after
	}
	v := line[start:end]
	if f != formPair && !n.classifyValue(line, from, f, start-1) {
		return out, after
	}
	if n.publicValue(line, f, v, after) || IsMarker(v) || isEncrypted(v) || n.keeps(v, f) {
		return out, after
	}
	if f != formPair && n.class.likely() && !n.weak && !n.unsure && !strings.HasSuffix(line[:n.start], "${") &&
		isExampleAssignment(line[n.start:n.end], line[start-1:]) {
		return out, after
	}
	return append(out, Finding{Start: start, End: end}), after
}

// An inner quote in NAME="$(cat "$FILE")" or NAME="${A:-"${B:-literal}"}"
// would end the value early. Match the whole assignment, capturing the
// nested default and any literal suffix separately.
const shellVar = `[A-Za-z_]\w*`
const fileRead = `\((?:cat|<)[ \t]+"\$(?:` + shellVar + `|\{` + shellVar + `\})"\)`
const nestedDefault = `\{` + shellVar + `:-"\$(?:` + shellVar + `|\{` + shellVar + `(?::-([^"\\${}]*))?\})"\}`

var quotedShellReference = regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?` + shellVar + `="\$(?:` + fileRead + `|` + nestedDefault + `)"([^ \t;]*)[ \t]*$`)

func quotedShellValue(line string, val int) (span, bool) {
	m := quotedShellReference.FindStringSubmatchIndex(line)
	if m == nil {
		return span{}, false
	}
	// Mask the whole word for a suffix, or when a marker would push
	// the next pass beyond the size limit.
	start, end := m[2], m[3]
	literal := start < end && !IsMarker(line[start:end])
	if m[4] < m[5] || literal && len(line)-(end-start)+idSize > maxHarmlessLen {
		return span{val, m[5]}, true
	}
	if literal {
		return span{start, end}, true
	}
	return span{}, true
}

const jsBinding = `(?:export[ \t]+)?(?:const|let|var)[ \t]+`
const jsAssignment = `^[ \t]*` + jsBinding + `[A-Za-z_]\w*[ \t]*=[ \t]*`
const jsEnvRef = `(?:process\.env|import\.meta\.env)\.[A-Z][A-Z0-9_]*!?`

var openMethodAssignment = regexp.MustCompile(`^[ \t]*(?:` + jsBinding + `)?[A-Za-z_]\w*[ \t]+=[ \t]+(?:[A-Za-z_]+\.)+[A-Za-z_]+\($`)

// A trailing comma distinguishes an object property from a bare setting.
var jsEnvProperty = regexp.MustCompile(`^[ \t]*[A-Za-z_]\w*[ \t]*:[ \t]*` + jsEnvRef + `,[ \t]*$`)
var jsEnvDeclaration = regexp.MustCompile(jsAssignment + jsEnvRef + `[ \t]*(?:;[ \t]*)?$`)

// Require a declaration for calls that isCall would not recognize. A bare
// assignment could also be a literal environment setting.
var jsDeclaration = regexp.MustCompile(jsAssignment + `$`)
var jsKeywordCall = regexp.MustCompile(`^` + jsKeyword + jsPath + `\(`)
var jsReferenceCall = regexp.MustCompile(`^` + jsPath + `\([A-Za-z_]+(?:\.[A-Za-z_]+)*\)$`)

func isReferenceCall(rhs string, size int) bool {
	if !jsReferenceCall.MatchString(rhs[:size]) {
		return false
	}
	if len(rhs) <= maxHarmlessLen {
		if tail := strings.Trim(rhs[size:], " \t"); tail == "" || tail == ";" {
			return true
		}
	}
	return fallbackStart.MatchString(rhs[:min(len(rhs), maxHarmlessLen)])
}

// Require a standalone assignment with spaces around the equals sign.
// A compact API_KEY=var.billing_key can be a literal environment value.
var terraformAssignment = regexp.MustCompile(`^[ \t]*[A-Za-z_]\w*[ \t]+=[ \t]+(?:var|local)\.[a-z_][a-z_0-9]*[ \t]*$`)

func isTerraformReference(line, field, rhs string) bool {
	if len(line) > maxHarmlessLen || !(strings.HasPrefix(rhs, "var.") || strings.HasPrefix(rhs, "local.")) {
		return false
	}
	v := strings.TrimRight(rhs, " \t")
	for _, noun := range []string{"key", "token", "secret"} {
		if strings.HasSuffix(v, "_"+noun) && hasSuffixFold(field, noun) {
			return !saysPassword(line) && terraformAssignment.MatchString(line)
		}
	}
	return false
}

// A PHP variable assignment or associative array entry, with one lookup.
// A plain API_KEY=$foo in a log may itself be the credential.
var phpLookup = regexp.MustCompile(`^\$[A-Za-z_]\w*(?:->[A-Za-z_]+|\['[A-Za-z_]+'\]|\["[A-Za-z_]+"\])[ \t]*(?:[,;)\]]+(?:[ \t]|$)|$)`)

func isPHPReference(line string, n name, val int) bool {
	if line[val] != '$' || len(line) > maxHarmlessLen {
		return false
	}
	start, end := n.outer()
	op := strings.TrimSpace(line[end:val])
	variable := op == "=" && start > 0 && line[start-1] == '$'
	entry := op == "=>" && n.quote != 0
	if !variable && !entry {
		return false
	}
	field := line[n.start:n.end]
	lookup := strings.TrimRight(phpLookup.FindString(line[val:]), " \t,;)]'\"")
	for _, noun := range []string{"key", "token", "secret"} {
		if hasSuffixFold(field, noun) && hasSuffixFold(lookup, noun) {
			return !saysPassword(field) && !saysPassword(lookup)
		}
	}
	return false
}

var exampleFields = wordSet{"api_key", "api_token", "access_token", "auth_token", "refresh_token", "token", "client_secret", "api_secret", "secret_key"}

// isExampleAssignment recognizes documentation like apiKey = "your_api_key".
// Require the entire value and a matching field. Never infer a placeholder
// from a prefix alone or accept a password that looks like an example.
func isExampleAssignment(field, rhs string) bool {
	var buf [48]byte
	if len(rhs) < len("put_token") {
		return false
	}
	var v string
	if rhs[0] == '"' || rhs[0] == '\'' {
		// A quoted example can be followed by another field or argument.
		end := strings.IndexByte(rhs[1:min(len(rhs), len(buf)+2)], rhs[0]) + 1
		if end == 0 {
			return false
		}
		after := skipHSpace(rhs, end+1)
		if after < len(rhs) && strings.IndexByte(",;)}]", rhs[after]) < 0 && !isComment(rhs, after) {
			return false
		}
		v = rhs[1:end]
	} else {
		if len(rhs) > len(buf) {
			return false
		}
		v = strings.TrimRight(rhs, " \t")
		v = strings.TrimRight(strings.TrimSuffix(v, ";"), " \t")
	}
	if len(v) < len("put_token") {
		return false
	}
	switch lowerASCII(v[0]) {
	case 'y', 'i', 'e', 'r', 'p':
	default:
		return false
	}
	for i := 0; i < len(v); i++ {
		buf[i] = lowerASCII(v[i])
		if buf[i] == '-' {
			buf[i] = '_'
		}
	}
	prefix, rest, _ := bytes.Cut(buf[:len(v)], []byte("_"))
	switch string(prefix) {
	case "your":
	case "replace":
		rest = bytes.TrimPrefix(rest, []byte("with_"))
		fallthrough
	case "insert", "enter", "put":
		rest = bytes.TrimPrefix(rest, []byte("your_"))
	default:
		return false
	}
	rest = bytes.TrimSuffix(rest, []byte("_here"))
	if len(rest) <= len("refresh_token") {
		key := string(rest)
		if exampleFields.has(key) {
			left, right, split := strings.Cut(key, "_")
			if eqFold(field, key) || split && (eqFold(field, left+right) || eqFold(field, left+"-"+right)) {
				return true
			}
		}
	}
	return isProviderExample(field, rest)
}

// OPENAI_API_KEY admits your_api_key and your_openai_api_key, never
// another provider or a generic suffix like your_key or your_token.
func isProviderExample(field string, key []byte) bool {
	var buf [maxNameLen]byte
	if len(field) == 0 || len(field) > len(buf) || !isAlpha(field[0]) || saysPassword(field) {
		return false
	}
	for i := 0; i < len(field); i++ {
		c := lowerASCII(field[i])
		if c == '-' {
			c = '_'
		}
		if !isWord(c) || i > 0 && c == '_' && buf[i-1] == '_' {
			return false
		}
		buf[i] = c
	}
	name := buf[:len(field)]
	// GITHUB_TOKEN=your_github_token, never GITHUB_TOKEN=your_token.
	// Keep generic signing secrets and encryption keys protected.
	exact := bytes.Equal(key, name) && !strings.ContainsAny(field, "0123456789")
	if exact && bytes.HasSuffix(name, []byte("_token")) {
		return true
	}
	for _, family := range exampleFields {
		if family != "token" && len(name) > len(family)+1 && bytes.HasSuffix(name, []byte("_"+family)) {
			return bytes.Equal(key, []byte(family)) || exact
		}
	}
	return false
}

// Match only complete expressions. A dotted credential or a plain identifier
// alone is too hard to tell apart from a literal value.
var configKey = regexp.MustCompile(`^[a-z]+\.(cfg|config)\.[A-Z][a-zA-Z]+Key$`)
var receiverField = regexp.MustCompile(`^(this|self)\.[a-z]{2,}[0-9]*([A-Z][a-z]+){2,}$`)
var shellLookup = regexp.MustCompile("^`(cat|etcdctl get) /[a-zA-Z0-9_./-]+`([ \t]|$)")
var wrappedHeader = regexp.MustCompile(`^[a-zA-Z_]\w*\(([a-zA-Z_]\w*\.)*[Hh]eaders?\.[gG]et\(("[a-zA-Z-]+"|'[a-zA-Z-]+')\)\)$`)

// isVariable reports whether the value line[at:end] is a variable in source code
// or in a template: api_key=api_key, token={token}.
func isVariable(line string, at, end int, n name) bool {
	v, name := line[at:end], line[n.start:n.end]
	if len(line)-at <= maxHarmlessLen {
		expr := strings.TrimRight(line[at:], " \t\r")
		if len(expr) > 0 && (expr[len(expr)-1] == ';' || expr[len(expr)-1] == ',') {
			expr = strings.TrimRight(expr[:len(expr)-1], " \t")
		}
		if strings.HasSuffix(line[:at], " = ") && (strings.HasPrefix(v, "this.") || strings.HasPrefix(v, "self.")) && receiverField.MatchString(expr) {
			return true
		}
		if v[0] == '`' && shellLookup.MatchString(expr) {
			return true
		}
		// api_key = client.cfg.BillingKey
		if line[at-1] == ' ' && strings.HasSuffix(v, "Key") && configKey.MatchString(expr) {
			return true
		}
		// A quote ends v in token=extract(req.headers.get("Authorization")).
		if strings.HasSuffix(expr, "))") && wrappedHeader.MatchString(expr) {
			return true
		}
	}
	if v[0] == '{' && len(v) <= maxNameLen/4 && end < len(line) && line[end] == '}' && (end+1 == len(line) || !isWord(line[end+1])) {
		c, _ := classify(v[1:])
		return c != classNone && strings.Trim(v[1:], "_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == ""
	}
	return v == name[strings.LastIndexByte(name, '.')+1:]
}

// isKeyPage reports whether line[at:end] is the address of the page where one
// gets a key, as in "API key: https://example.com/api-keys", and ends the line.
func isKeyPage(line string, at, end int) bool {
	v := line[at:end]
	rest, ok := strings.CutPrefix(v, "https://")
	return ok && len(v) <= maxHarmlessLen && isBlank(line[end:]) && strings.Trim(rest, "abcdefghijklmnopqrstuvwxyz./-") == "" &&
		(strings.HasSuffix(rest, "/api-keys") || strings.HasSuffix(rest, "/tokens"))
}

// isNameService reports whether v, after passwd:, is a line of the file
// /etc/nsswitch.conf, which lists where users are looked up.
func isNameService(v string) bool {
	if len(v) > maxHarmlessLen/4 || !strings.HasPrefix(v, "files ") && !strings.HasPrefix(v, "compat ") {
		return false
	}
	for w := range strings.FieldsSeq(v) {
		if !slices.Contains(nameServices, w) {
			return false
		}
	}
	return true
}

var nameServices = []string{"files", "compat", "systemd", "sss", "ldap", "nis", "db", "winbind"}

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

// matchCodeSentence hides the number in "your verification code is 123456".
func matchCodeSentence(line string, from, at int, out []Finding) ([]Finding, int) {
	end := at + len("code is")
	before := strings.TrimRight(line[max(0, at-maxPrefix):at], " -")
	word := before[strings.LastIndexAny(before, " -\"'")+1:]
	if !codeWords.has(word) && !hasSuffixFold(before, "one-time") && !hasSuffixFold(before, "one time") {
		return out, end
	}
	if end < len(line) && line[end] == ':' {
		end++
	}
	i := skipHSpace(line, end)
	j := codeEnd(line, i)
	if i == end || !isCode(line[i:j]) || j < len(line) && isWord(line[j]) {
		return out, end
	}
	return append(out, Finding{Start: i, End: j}), j
}
