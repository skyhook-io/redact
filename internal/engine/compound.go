package engine

import "strings"

// These names are hints only beside a literal value. Adding them to classify
// would also change which shell references and Kubernetes names we leave alone.
func compoundField(key string) bool {
	if len(key) > maxNameLen || !hasSuffixFold(key, "token") && !hasSuffixFold(key, "cookie") {
		return false
	}
	// In annotation keys the text scanner starts after the slash.
	if slash := strings.LastIndexByte(key, '/'); slash >= 0 {
		if hasSuffixFold(key[:slash+1], "checksum/") {
			return false
		}
		key = key[slash+1:]
	}
	for i := range len(key) {
		if !isNameByte(key[i]) {
			return false
		}
	}
	var buf [maxWords]string
	words := splitWords(key, &buf)
	last := words[len(words)-1]
	cookie := eqFold(last, "cookie")
	if cookie {
		if len(words) < 2 {
			return false
		}
		prefix := words[len(words)-2]
		if eqFold(prefix, "set") || cookieAttributes.has(prefix) {
			return false
		}
	} else {
		// Ordinary split token names (including nextPageToken) already have
		// a decision in classify. Only consider fused words like vendortoken.
		if len(last) <= len("token") || !hasSuffixFold(last, "token") {
			return false
		}
		stem := last[:len(last)-len("token")]
		for _, suffix := range compoundExclusions {
			if hasSuffixFold(stem, suffix) {
				return false
			}
		}
		words[len(words)-1] = stem
	}
	for _, w := range words {
		if publicWords.has(w) || !cookie && countWords.has(w) || settingWords.has(w) {
			return false
		}
	}
	return true
}

// Match only specific suffixes here. Using every count word as a suffix
// would exclude accounttoken ("count") and developertoken ("per").
var compoundExclusions = wordSet{"page", "next", "continuation", "sync", "cursor", "delta", "pagination", "resume", "public", "publishable"}

const (
	minOpaqueLen = 24
	maxOpaqueLen = 256
)

// opaqueLength returns the size of a generated prefix including up to two padding
// bytes. Require several switches between letters and digits so identifiers
// like AWSELBAuthSessionCookie-0 stay readable. Reject hex IDs and UUIDs.
func opaqueLength(s string) int {
	if len(s) < minOpaqueLen {
		return 0
	}
	var upper, lower, nonHex bool
	last, turns, i := byte(0), 0, 0
scan:
	for ; i < len(s) && i < maxOpaqueLen; i++ {
		c := s[i]
		var kind byte
		switch {
		case isAlpha(c):
			upper = upper || isUpper(c)
			lower = lower || isLower(c)
			nonHex = nonHex || lowerASCII(c) > 'f'
			kind = 'a'
		case isDigit(c):
			kind = '0'
		case c == '-' || c == '_' || c == '.' || c == '~' || c == '+' || c == '/':
			nonHex = nonHex || c != '-'
			continue
		default:
			break scan
		}
		if last != 0 && last != kind {
			turns++
		}
		last = kind
	}
	if i < minOpaqueLen || turns < 3 || !nonHex || !upper || !lower || isObjectPath(s[:i]) || harmless(s[:i]) {
		return 0
	}
	for pad := 0; pad < 2 && i < len(s) && s[i] == '='; pad++ {
		i++
	}
	return i
}

func compoundValue(line string, n name, out []Finding) []Finding {
	// Include an annotation prefix when looking for the opening quote.
	if n.start > 0 && line[n.start-1] == '/' {
		for n.start > 0 && n.end-n.start < maxNameLen && (line[n.start-1] == '/' || isNameByte(line[n.start-1])) {
			n.start--
		}
	}
	n.readQuote(line)
	f, at := n.separator(line)
	if f != formField && f != formAssign && f != formColon {
		return out
	}
	// Bound the quoted scan even if the closing quote is missing.
	if v, after, ok := quoted(line[:min(len(line), at+maxOpaqueLen+2+maxPrefix)], at); ok {
		if v.end > v.start && v.end < after && opaqueLength(line[v.start:v.end]) == v.end-v.start {
			return append(out, Finding{Start: v.start, End: v.end})
		}
		return out
	}
	size := opaqueLength(line[at:])
	end := at + size
	if size == 0 || !opaqueBoundary(line, end) || isExpression(line, at, end, f, classNone) {
		return out
	}
	return append(out, Finding{Start: at, End: end})
}

// A backslash may end the logged string or continue it (for example, \/).
func opaqueBoundary(line string, end int) bool {
	if end == len(line) || line[end] == 0 || isSpace(line[end]) || strings.IndexByte("|,;&#)]}\"'`<>", line[end]) >= 0 {
		return true
	}
	if line[end] == ':' {
		return end+1 == len(line) || isSpace(line[end+1])
	}
	if line[end] != '\\' {
		return false
	}
	j := end + countBackslashesForward(line, end)
	if j+5 <= len(line) && line[j] == 'u' {
		switch line[j+1 : j+5] {
		case "003c", "003C", "003e", "003E", "0022", "0027":
			return true
		}
	}
	return isEscapedDelimiter(line, j) || j < len(line) && strings.IndexByte("\"'&;|", line[j]) >= 0
}
