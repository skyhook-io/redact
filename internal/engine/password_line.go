package engine

import (
	"encoding/json"
	"strings"
)

type passwordHint byte

const (
	noPassword passwordHint = iota
	possiblePassword
	explicitPassword
)

// passwordLabel runs only for a named field without an inline value.
// Leave JSON fields, lists and assignments to their existing rules.
func passwordLabel(line string, end int) passwordHint {
	if end == 0 || end >= len(line) || line[end] == '"' || strings.TrimSpace(strings.TrimPrefix(line[end:], "'")) != ":" {
		return noPassword
	}
	start := end
	for start > 0 && isNameByte(line[start-1]) {
		start--
	}
	key := line[start:end]
	if !hasSuffixFold(key, "password") && !hasSuffixFold(key, "passwd") &&
		!hasSuffixFold(key, "passphrase") && !hasSuffixFold(key, "pwd") {
		return noPassword
	}
	// Look back far enough for "Enter your current password:".
	prefix := strings.TrimRight(line[:start], " \t'")
	if hasSuffixFold(prefix, "'s") {
		return noPassword
	}
	hint := possiblePassword
	if isEnvVarName(key) {
		hint = explicitPassword
	}
	for word := range strings.FieldsSeq(prefix[max(0, len(prefix)-maxPrefix):]) {
		switch {
		case eqFold(word, "enter"), eqFold(word, "re-enter"), eqFold(word, "invalid"):
			return noPassword
		case eqFold(word, "generated"), hasSuffixFold(word, "-generated"):
			hint = explicitPassword
		}
	}
	return hint
}

// A standalone word after "Password:" might be a status message. Require
// more evidence than for an explicit label such as "Generated password:".
func (hint passwordHint) value(content string) Finding {
	word := strings.TrimRight(content, " \t")
	if len(word) < 4 || strings.ContainsAny(word, " \t") || strings.HasSuffix(word, ":") ||
		word[0] == '`' || strings.Trim(word, "-=") == "" {
		return Finding{}
	}
	// A name followed by a single '=' can also be padded Base64.
	// Of the name characters, only '.' is outside the URL-safe alphabet.
	if hasNameEqAfter(word, 0, false) {
		key, rhs, _ := strings.Cut(word, "=")
		if rhs != "" || len(word)%4 != 0 || strings.Contains(key, ".") || isAllUpperName(key) {
			return Finding{}
		}
	}
	if (word[0] == '{' || word[0] == '[') && json.Valid([]byte(word)) {
		return Finding{}
	}
	v, after, ok := quoted(word, 0)
	if ok {
		if after != len(word) {
			return Finding{}
		}
		word = word[v.start:v.end]
	} else {
		v = span{0, len(word)}
	}
	if len(word) < 4 || len(word) <= maxHarmlessLen && harmless(word) {
		return Finding{}
	}
	if !ok && hint == possiblePassword {
		if isNumeric(word) && !isDigits(word) {
			return Finding{} // dates, times and separators
		}
		has := contentOf(word)
		if (has.lower || has.upper) && (!has.digit || len(word) < 6 || isMeasure(word)) {
			return Finding{}
		}
		if strings.ContainsAny(word, "/:") && !isGenerated(word) {
			return Finding{}
		}
		if strings.Contains(word, ".") && strings.ContainsAny(word[len(word)-1:], "$#") { // bash-5.1$
			return Finding{}
		}
	}
	return Finding{Rule: "named-value", Start: v.start, End: v.end}
}
