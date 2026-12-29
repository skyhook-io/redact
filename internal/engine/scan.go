package engine

import "strings"

const (
	// Values longer than maxHarmlessLen are never treated as harmless, so any
	// lookahead before deciding to hide stays bounded and linear overall.
	maxHarmlessLen = 256
	// Maximum lookahead after ';', '&', or ',' to check whether a "name=" follows.
	maxSepLookahead = 64
)

// isPlaceholder reports whether line[at:] starts with words in brackets that a
// tool prints in place of a value: (sensitive value), <set to the key …>.
func isPlaceholder(line string, at int) bool {
	var closing byte
	switch {
	case at+1 >= len(line) || !isLower(line[at+1]):
		return false
	case line[at] == '(':
		closing = ')'
	case line[at] == '<':
		closing = '>'
	default:
		return false
	}
	end := strings.IndexByte(line[at:min(len(line), at+maxHarmlessLen)], closing)
	return end > 0 && strings.IndexByte(line[at:at+end], ' ') > 0 &&
		(at+end+1 == len(line) || !isWord(line[at+end+1]))
}

func isListElemBefore(line string, openQuoteStart int) bool {
	i := openQuoteStart
	for i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
		i--
	}
	return i > 0 && (line[i-1] == '[' || line[i-1] == ',')
}

func skipHSpace(line string, i int) int {
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return i
}

func countBackslashesForward(line string, i int) int {
	j := i
	for j < len(line) && line[j] == '\\' {
		j++
	}
	return j - i
}

func assignOpLen(line string, i int) int {
	if i >= len(line) {
		return 0
	}
	switch line[i] {
	case '=':
		if i+1 < len(line) {
			if line[i+1] == '=' {
				return 0
			}
			if line[i+1] == '>' {
				return 2
			}
		}
		return 1
	case ':':
		if i+1 < len(line) && line[i+1] == '=' {
			return 2
		}
	}
	return 0
}

func isDoubleColonOrAssign(line string, i int) bool {
	return i+1 < len(line) && (line[i+1] == ':' || line[i+1] == '=')
}

func isColonExcluded(line string, i int) bool {
	if i+1 >= len(line) {
		return false
	}
	if line[i+1] == ':' || line[i+1] == '=' {
		return true
	}
	if i+2 < len(line) && line[i+1] == '/' && line[i+2] == '/' {
		return true
	}
	if i+2 < len(line) && line[i+1] == '\\' && line[i+2] == '/' {
		return true
	}
	return false
}

func isNonScalarStart(line string, pos int, f form) bool {
	if pos >= len(line) {
		return false
	}
	c := line[pos]
	if c == '[' && markerLen(line[pos:]) != 0 {
		return false
	}
	if f == formColon || f == formPair {
		switch c {
		case '*':
			return !strings.HasPrefix(line[pos:], "********") // *alias or **Markdown**, not a masked preview
		case '[', '{', '|', '>', '&', '!':
			return true
		}
	} else if f == formField {
		if c == '[' || c == '{' {
			return true
		}
	}
	return false
}

func isAllUpperName(name string) bool {
	hasUpper := false
	for i := 0; i < len(name); i++ {
		if isLower(name[i]) {
			return false
		}
		if isUpper(name[i]) {
			hasUpper = true
		}
	}
	return hasUpper
}

// scanQuoted finds the end of a quoted value starting at start (immediately
// after the opening quote q, which was preceded by k backslashes). It returns
// (valEnd, nextPos) where valEnd excludes the closing quote and its k
// backslashes, and nextPos is where scanning should resume.
func scanQuoted(line string, start int, q byte, k int) (int, int) {
	period := 2 * (k + 1)
	for i := start; i < len(line); i++ {
		c := line[i]
		if c != '"' && c != '\'' {
			continue
		}
		r := backslashes(line, i)
		if c == q && q == '\'' && k == 0 && r == 0 && i+1 < len(line) && line[i+1] == q {
			i++ // '' is how YAML and SQL write a quote inside quotes
			continue
		}
		if c == q && r%period == k {
			if q == '\'' && k == 0 && strings.HasPrefix(line[i+1:], `\''`) {
				i += len(`\''`) // how a shell writes a quote inside quotes
				continue
			}
			return i - k, i + 1
		}
		// m is the escape level closed by r backslashes (trailing 1-bits of r).
		m := r &^ (r + 1)
		if c == q && m < k {
			return i - m, i - m
		}
		if q == '\'' && c == '"' && m <= k && endsString(line, i+1) && strings.IndexByte(line[max(0, start-1024):start], '"') >= 0 {
			return i - m, i - m
		}
	}
	return len(line), len(line)
}

// endsString reports whether a double quote right before i looks like the end
// of a JSON string around the value, and not like a part of it.
func endsString(line string, i int) bool {
	i = skipHSpace(line, i)
	return i == len(line) || strings.IndexByte(",:}]", line[i]) >= 0
}

// endsUnquoted are the bytes that can end a value without quotes.
var endsUnquoted = func() (t [256]bool) {
	for _, c := range []byte("\x00 \t\r\n\v\f\"[\\\x1b'`)]}>;&,") {
		t[c] = true
	}
	return t
}()

// scanUnquoted returns the end offset of an unquoted value starting at start.
func scanUnquoted(line string, start int) int {
	n := len(line)
	i := scanTemplatePrefix(line, start)
	for i < n {
		c := line[i]
		if !endsUnquoted[c] {
			i++
			continue
		}
		if isSpace(c) || c == '"' || c == 0 { // /proc/1/environ has zeros between values
			return i
		}
		if c == '[' {
			if size := markerLen(line[i:]); size != 0 {
				i += size
				continue
			}
		}
		switch c {
		case '\\':
			j := i + 1
			for j < n && line[j] == '\\' {
				j++
			}
			bs := j - i
			if bs%2 == 1 {
				if isEscapedAmpersand(line, j) && !isValueOverAfter(line, j+5) && !hasNameEqAfter(line, j+5, false) {
					i = j + 5
					continue
				}
				if isEscapedDelimiter(line, j) {
					return i
				}
				if j < n && (line[j] == '"' || line[j] == '\'') {
					return i
				}
				if j+1 < n && line[j] == ' ' && isWord(line[j+1]) {
					j++ // a shell takes "\ " for a space in the value
				}
			}
			i = j
			continue
		case '\x1b':
			if skipColor(line, i+1, n) > i+1 {
				return i
			}
		case '\'', '`', ')', ']', '}', '>':
			if i+1 >= n || !isWord(line[i+1]) {
				return i
			}
		case ';', '&', ',':
			if isValueOverAfter(line, i+1) || hasNameEqAfter(line, i+1, c == ';') {
				return i
			}
		}
		i++
	}
	return n
}

// scanTemplatePrefix advances past a leading template (${...}, $(...), {{...}},
// or <placeholder>) so its closing delimiter or internal spaces do not split it
// before harmless checks it. It scans at most maxHarmlessLen bytes and never
// crosses an unescaped double quote.
func scanTemplatePrefix(line string, start int) int {
	n := len(line)
	if start+2 > n {
		return start
	}
	limit := min(n, start+maxHarmlessLen)
	switch line[start] {
	case '$':
		if line[start+1] == '{' {
			depth := 1
			for i := start + 2; i < limit; i++ {
				if line[i] == '"' && backslashes(line, i)%2 == 0 {
					return start
				}
				if line[i] == '{' {
					depth++
				} else if line[i] == '}' {
					depth--
					if depth == 0 {
						return i + 1
					}
				}
			}
		} else if line[start+1] == '(' {
			depth := 1
			for i := start + 2; i < limit; i++ {
				if line[i] == '"' && backslashes(line, i)%2 == 0 {
					end := strings.IndexByte(line[i+1:limit], '"')
					if line[i-1] != ' ' || end < 0 {
						return start
					}
					i += end + 1 // $(cat "$PASSWORD_FILE")
					continue
				}
				if line[i] == '(' {
					depth++
				} else if line[i] == ')' {
					depth--
					if depth == 0 {
						return i + 1
					}
				}
			}
		}
	case '{':
		if line[start+1] == '{' {
			for i := start + 2; i+1 < limit; i++ {
				if line[i] == '"' && backslashes(line, i)%2 == 0 {
					return start
				}
				if line[i] == '}' && line[i+1] == '}' {
					return i + 2
				}
			}
		}
	case '<':
		if isAlpha(line[start+1]) {
			for i := start + 1; i < limit; i++ {
				c := line[i]
				if c == '>' {
					if isTemplate(line[start : i+1]) {
						return i + 1
					}
					return start
				}
				if !isAlnum(c) && c != '_' && c != '-' && c != '.' && c != ' ' {
					return start
				}
			}
		}
	}
	return start
}

// isEscapedDelimiter reports whether line[j:] starts the rest of a backslash
// escape that terminates an unquoted value (\n, \r, \t, \u0026, or ANSI color).
func isEscapedDelimiter(line string, j int) bool {
	n := len(line)
	if j >= n {
		return false
	}
	switch line[j] {
	case 'n', 'r', 't':
		return true
	case 'u':
		if j+5 <= n {
			if code := line[j+1 : j+5]; code == "0026" || code == "0000" {
				return true
			}
			if eqFold(line[j+1:j+5], "001b") && skipColor(line, j+5, n) > j+5 {
				return true
			}
		}
	case 'x':
		if j+3 <= n && eqFold(line[j+1:j+3], "1b") && skipColor(line, j+3, n) > j+3 {
			return true
		}
	case '0':
		if j+3 <= n && line[j:j+3] == "033" && skipColor(line, j+3, n) > j+3 {
			return true
		}
	}
	return false
}

func isValueOverAfter(line string, pos int) bool {
	if pos >= len(line) {
		return true
	}
	c := line[pos]
	if isSpace(c) || c == 0 {
		return true
	}
	switch c {
	case '"', '\'', '`', ')', ']', '}', '>':
		return true
	case '\\':
		j := pos + 1
		for j < len(line) && line[j] == '\\' {
			j++
		}
		if (j-pos)%2 == 1 && (isEscapedDelimiter(line, j) || j < len(line) && (line[j] == '"' || line[j] == '\'')) {
			return true
		}
	case '\x1b':
		if skipColor(line, pos+1, len(line)) > pos+1 {
			return true
		}
	}
	return false
}

// isEscapedAmpersand reports whether u0026 is at line[j:], as Go writes & in
// JSON after a backslash.
func isEscapedAmpersand(line string, j int) bool {
	return j+5 <= len(line) && line[j:j+5] == "u0026"
}

// hasNameEqAfter reports whether line[pos:] starts with "name=" within
// maxSepLookahead bytes. When allowSpace is true (after ';'), spaces inside the
// name are accepted so ADO.NET keys like "User Id=sa" end the previous value.
func hasNameEqAfter(line string, pos int, allowSpace bool) bool {
	n := len(line)
	if pos >= n || !(isAlpha(line[pos]) || line[pos] == '_') {
		return false
	}
	limit := min(n, pos+maxSepLookahead)
	for j := pos + 1; j < limit; j++ {
		c := line[j]
		if c == '=' {
			return !(j+1 < n && line[j+1] == '=')
		}
		if isNameByte(c) || (allowSpace && c == ' ') {
			continue
		}
		return false
	}
	return false
}

func isPlainNumber(v string) bool {
	if len(v) == 0 {
		return false
	}
	i := 0
	if v[i] == '-' || v[i] == '+' {
		i++
		if i >= len(v) {
			return false
		}
	}
	digits := 0
	for i < len(v) && isDigit(v[i]) {
		i++
		digits++
	}
	if i < len(v) && v[i] == '.' {
		i++
		frac := 0
		for i < len(v) && isDigit(v[i]) {
			i++
			frac++
		}
		if frac == 0 {
			return false
		}
	}
	return digits > 0 && i == len(v)
}

func isJSONNumber(v string) bool {
	n := len(v)
	if n == 0 {
		return false
	}
	i := 0
	if v[i] == '-' {
		i++
		if i >= n {
			return false
		}
	}
	if v[i] == '0' {
		i++
	} else if isDigit(v[i]) {
		for i < n && isDigit(v[i]) {
			i++
		}
	} else {
		return false
	}
	if i < n && v[i] == '.' {
		i++
		start := i
		for i < n && isDigit(v[i]) {
			i++
		}
		if i == start {
			return false
		}
	}
	if i < n && (v[i] == 'e' || v[i] == 'E') {
		i++
		if i < n && (v[i] == '+' || v[i] == '-') {
			i++
		}
		start := i
		for i < n && isDigit(v[i]) {
			i++
		}
		if i == start {
			return false
		}
	}
	return i == n
}

func isJSONDelim(c byte) bool {
	return isSpace(c) || c == ',' || c == '}' || c == ']'
}

func quotedMarker(q byte, k int) string {
	switch {
	case q == '"' && k == 0:
		return `"` + Marker + `"`
	case q == '"' && k == 1:
		return `\"` + Marker + `\"`
	case q == '"' && k == 3:
		return `\\\"` + Marker + `\\\"`
	case q == '\'' && k == 0:
		return `'` + Marker + `'`
	case q == '\'' && k == 1:
		return `\'` + Marker + `\'`
	}
	bs := strings.Repeat(`\`, k)
	qs := string(q)
	return bs + qs + Marker + bs + qs
}

var flagProseWords = wordSet{
	"flag", "flags", "option", "options", "arg", "args", "argument", "arguments",
	"param", "params", "parameter", "parameters", "switch", "field", "setting",
	"value", "values", "via", "instead", "takes", "accepts", "expects", "requires",
	"sets", "specifies", "overrides", "enables", "disables", "uses", "used", "using",
	"allows", "provides", "controls", "defines", "configures", "default", "defaults",
	"before", "after", "above", "below", "between", "through", "during", "within",
	"about", "over", "under", "onto", "until", "while", "unless", "since", "because",
	"although", "though", "whether", "than", "then", "else", "just", "even", "still",
	"here", "there", "it", "its", "they", "them", "their", "you", "your", "we", "our",
	"am", "done", "so", "who", "whom", "whose", "what",
}
