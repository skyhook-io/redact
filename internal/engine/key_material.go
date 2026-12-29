package engine

import (
	"encoding/base64"
	"strings"
)

// Match a generated value immediately after a credential label. Don't
// search past the connector: a nearby request ID can look just as random.
func (n name) generatedLiteral(line string) (span, bool) {
	if n.plural || len(line)-n.end < 33 {
		return span{}, false
	}
	// Read a quoted phrase on a copy, leaving the ordinary field scan alone.
	if n.quote == 0 && line[n.end] == '"' {
		if !n.readPhrase(line, 0, ' ') || n.plural {
			return span{}, false
		}
	}
	_, end := n.outer()
	markdown := n.quote == 0 && line[end] == '`' && n.start > 0 && line[n.start-1] == '`'
	if markdown {
		end++
	}
	i := skipHSpace(line, end)
	if i == len(line) {
		return span{}, false
	}
	var start int
	switch {
	case markdown && (line[i] == ':' || assignOpLen(line, i) == 1):
		start = i + 1
	case strings.HasPrefix(line[end:], "= "):
		start = end + 2
	case i > end || line[i] == ':':
		if line[i] == ':' {
			i = skipHSpace(line, i+1)
		}
		start = credentialConnector(line, i)
		if start == i {
			return span{}, false
		}
	default:
		return span{}, false
	}
	v, ok := credentialLiteral(line, skipHSpace(line, start))
	if !ok {
		return span{}, false
	}
	s, field := line[v.start:v.end], line[n.start:n.end]
	if n.class == classFernet {
		return v, fernetKey(s)
	}
	if eqFold(field, "api key") || eqFold(field, "key") && hasSuffixFold(line[:n.start], "api ") && startsAt(line, n.start-4) {
		field = "api_key"
	}
	if strings.HasPrefix(s, "projects/") && strings.Contains(s, "/secrets/") {
		return span{}, false // Google Secret Manager resource name
	}
	if isPublicValue(field, s) || n.class == classToken && isPublicToken(s) || !n.credentialLabel(line) {
		return span{}, false
	}
	if eqFold(field, "aes_key") && (len(s) == 32 || len(s) == 48 || len(s) == 64) && isHex(s) {
		return v, true
	}
	return v, opaqueLength(s) == len(s) && !isUUID(s)
}

// For "SECRET: loaded: <value>", keep the connector outside the mask
// and its ID. Leave longer YAML scalars to the ordinary field rules.
// Recognize an existing marker too, so a second pass keeps the same label.
func (n *name) onlyCredential(line string, val int, v span, found bool) bool {
	start := credentialConnector(line, val)
	if start == val || start == len(line) {
		return false
	}
	q := line[start]
	quoted := q == '\'' || q == '"' || q == '`'
	if quoted {
		start++
	}
	end := v.end
	if !found {
		size := markerLen(line[start:])
		if size == 0 {
			return false
		}
		end = start + size
	} else if v.start != start {
		return false
	}
	if quoted {
		if end == len(line) || line[end] != q {
			return false
		}
		end++
	}
	// In a log, the next field is independent. At the start of a line
	// preserve the full YAML scalar unless only punctuation or a comment follows.
	if !startsLine(line, n.start) {
		return true
	}
	if end < len(line) && line[end] == '.' {
		end++
	}
	end = skipHSpace(line, end)
	return isBlank(line[end:]) || isComment(line, end)
}

// Consume at most one connector. A bare "to" can introduce a recipient.
func credentialConnector(line string, at int) int {
	for _, link := range []string{"is set to ", "was set to ", "set to ", "loaded: ", "received: ", "resolved: ", "verified: ", "is ", "was "} {
		if hasPrefixFold(line[at:], link) {
			return skipHSpace(line, at+len(link))
		}
	}
	return at
}

// Include qualifiers in "public API key" and "page token". The first
// word of "secret key" can itself have triggered the name detector.
func (n *name) credentialLabel(line string) bool {
	if n.class >= classSecret && !eqFold(line[n.start:n.end], "token") {
		return true
	}
	if n.class != classWeak && n.class != classToken {
		return false
	}
	start := n.start
	for range 2 {
		if start == 0 || line[start-1] != ' ' {
			break
		}
		i := start - 1
		for i > 0 && start-i < maxNameLen && isAlpha(line[i-1]) {
			i--
		}
		if i == start-1 {
			break
		}
		start = i
	}
	c, _ := classify(line[start:n.end])
	return c == classStrong || c == classToken
}

// Read a whole 32–64 byte literal, optionally quoted. Don't take a prefix
// of a longer string or a piece of an expression.
func credentialLiteral(line string, start int) (span, bool) {
	if start >= len(line) {
		return span{}, false
	}
	q := line[start]
	quoted := q == '"' || q == '\'' || q == '`'
	if quoted {
		start++
	}
	end := start
	for end < len(line) && end-start < 64 && (isBase64URL(line[end]) || line[end] == '+' || line[end] == '/' || line[end] == '=') {
		end++
	}
	if end-start < 32 {
		return span{}, false
	}
	v := span{start, end}
	if quoted {
		return v, end < len(line) && line[end] == q
	}
	period := end < len(line) && line[end] == '.' && opaqueBoundary(line, end+1)
	return v, period || opaqueBoundary(line, end)
}

// AES labels give the exact key size in bits. Fernet keys encode 32 bytes
// in padded URL-safe Base64. Only accept a literal in a constructor call.
func matchKeyMaterial(line string, from, at int, out []Finding) ([]Finding, int) {
	if !startsAt(line, at) {
		return out, at + 1
	}
	fernet := lowerASCII(line[at]) == 'f'
	constructor := fernet && line[at+len("fernet")] == '('
	var i int
	if constructor {
		i = skipHSpace(line, at+len("fernet("))
		if i < len(line) && line[i] == 'b' {
			i++
		}
		if i == len(line) || line[i] != '"' && line[i] != '\'' {
			return out, at + 1
		}
	} else {
		i = at + len("aes-128 key")
		if fernet {
			i = at + len("fernet key")
		}
		i = skipHSpace(line, i)
		if i < len(line) && (line[i] == ':' || line[i] == '=') {
			i = skipHSpace(line, i+1)
		} else if !isSpace(line[i-1]) {
			return out, at + 1
		}
		i = credentialConnector(line, i)
	}
	v, ok := credentialLiteral(line, i)
	if !ok {
		return out, at + 1
	}
	s := line[v.start:v.end]
	if fernet {
		if !fernetKey(s) {
			return out, at + 1
		}
	} else {
		bits := line[at+4 : at+7]
		if !(bits == "128" && len(s) == 32 || bits == "192" && len(s) == 48 || bits == "256" && len(s) == 64) || !isHex(s) {
			return out, at + 1
		}
	}
	return append(out, Finding{Start: v.start, End: v.end}), at + 1
}

func fernetKey(s string) bool {
	if len(s) != 44 || s[43] != '=' {
		return false
	}
	var raw [33]byte
	n, err := base64.URLEncoding.Strict().Decode(raw[:], []byte(s))
	return err == nil && n == 32
}
