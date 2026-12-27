package engine

import "strings"

const (
	pemBeginPrefix = "-----BEGIN "
	pemEndPrefix   = "-----END "
	pemDashes      = "-----"
	pemMaxLabel    = 60
)

func pemDetectors() []detector {
	return []detector{{
		id:      "private-key",
		anchors: []string{pemBeginPrefix},
		match:   matchPEM,
	}}
}

// keyLine looks at a line after the header of a private key. In a log, a diff or
// source code every line can have something before and after the key.
func (b *block) keyLine(line string) (f Finding, skip bool) {
	f.Rule = "private-key"
	if field := b.field; field != "" {
		i := strings.Index(line, field)
		if i < 0 {
			b.kind = opensNothing
			return Finding{}, false
		}
		start := i + len(field)
		end, _ := scanQuoted(line, start, '"', 0)
		value := strings.TrimSuffix(strings.TrimSuffix(line[start:end], `\n`), `\r`)
		b.field = ""
		if hidden, _ := b.keyLine(value); hidden.Start < hidden.End {
			f.Start, f.End = start, start+len(value)
		}
		b.field = field
		return f, false
	}
	content := line[:trimEOL(line)]
	lead := trimPEMLead(content)
	// hide hides content[start:end], and the line with it if nothing is left.
	hide := func(start, end int) (Finding, bool) {
		f.Start, f.End = start, end
		if start == lead {
			f.Start, f.hasWith = 0, true
			if isHorizSpaceOrCR(content[end:]) {
				f.End = len(line)
			}
		}
		return f, f.End == len(line) || b.kind == opensKey
	}

	if i := strings.Index(content, pemEndPrefix); i >= 0 {
		if n, ok := parsePEMFooter(content[i:]); ok {
			b.kind = opensNothing
			start := i
			if v := keyText(content[:i]); i > 0 && !isSpace(content[i-1]) && v.start < v.end {
				start = v.start
			}
			return hide(start, i+n)
		}
	}
	if lead == len(content) && b.afterHeader {
		b.afterHeader = false
		return hide(lead, lead)
	}
	if lead == len(content) {
		b.seenShort = b.seenLine // a word after it is no longer part of the key
		return Finding{}, false
	}
	if i := armorHeader(content, b.pgp); i >= 0 {
		b.afterHeader = true
		return hide(i, len(content))
	}
	v := keyText(content)
	alone := v.start == lead && isHorizSpaceOrCR(content[v.end:])
	long := v.end-v.start >= 32
	// Only the last line of a key is short, and it can look like a word.
	short := b.seenLine && !b.seenShort && alone && v.end-v.start >= 4
	if b.afterHeader && !long {
		b.afterHeader = false // the blank line, behind the prefix of a log
		return Finding{}, false
	}
	if !short && (!isPEMBodyLine(content[v.start:v.end], b.pgp) || !alone && !long && (!b.seenLine || b.seenShort)) {
		b.kind = opensNothing
		return Finding{}, false
	}
	b.afterHeader, b.seenLine, b.seenShort = false, true, b.seenShort || !long
	return hide(v.start, v.end)
}

// keyText returns the last stretch of base64 in line, without the punctuation
// that can follow it in JSON or source code, as in "…\n" +.
func keyText(line string) span {
	end := len(line)
trim:
	for end > 0 {
		switch line[end-1] {
		case ' ', '\t', '\r', '"', '\'', '`', ',', ';', ')', ']', '}':
			end--
		case '+':
			if end < 2 || isAlnum(line[end-2]) || line[end-2] == '/' || line[end-2] == '+' {
				break trim
			}
			end--
		case 'n', 'r':
			if end < 2 || line[end-2] != '\\' {
				break trim
			}
			end -= 2
		default:
			break trim
		}
	}
	start := end
	for start > 0 {
		c := line[start-1]
		if !isAlnum(c) && c != '+' && c != '/' && c != '=' && (c != '\\' || start == end || line[start] != '/') {
			break
		}
		start--
	}
	if i := start + trimPEMLead(line[start:end]); start == 0 {
		start = i // the + of a diff
	}
	return span{start, end}
}

func matchPEM(line string, from, at int, out []Finding) ([]Finding, int) {
	label, hdrLen, ok := parsePEMHeader(line[at:])
	if !ok {
		return out, at + len(pemBeginPrefix)
	}
	hdrEnd := at + hdrLen
	rest := line[hdrEnd:]
	if strings.HasPrefix(rest, `\n`) {
		rest = strings.TrimLeft(rest[2:], "\"' +\\\t") // "-----BEGIN …\n" + in source code
	}
	if isHorizSpaceOrCR(rest) {
		return append(out, Finding{Start: at, End: hdrEnd, opens: opensKey}), hdrEnd
	}
	if keyField(line, at) != "" {
		// It can also be a program that looks for one, so the header stays.
		return append(out, Finding{Start: at, End: at, opens: opensKey}), hdrEnd
	}
	end, read, found := scanInlinePEM(line, hdrEnd, strings.Contains(label, "PGP"))
	if !found {
		return out, read
	}
	return append(out, Finding{Start: at, End: end}), read
}

// keyField returns what is before the private key's header at i if the header is
// all there is in a string of a log, such as "msg":" or msg=". The lines of the
// key can follow in the same field of the next lines.
func keyField(line string, i int) string {
	_, n, _ := parsePEMHeader(line[i:])
	rest, inQuotes := strings.CutPrefix(strings.TrimPrefix(strings.TrimPrefix(line[i+n:], `\r`), `\n`), `"`)
	if rest = strings.TrimLeft(rest, " \t\r\n"); !inQuotes || i < 4 || line[i-1] != '"' || rest != "" && !isWord(rest[0]) && rest[0] != ',' && rest[0] != '}' {
		return ""
	}
	end := i - 1
	for end > 0 && line[end-1] == ' ' {
		end--
	}
	if end == 0 || line[end-1] != ':' && line[end-1] != '=' {
		return ""
	}
	start := end - 1
	if line[start] == ':' {
		if start--; start < 0 || line[start] != '"' {
			return ""
		}
	}
	for start > 0 && isNameByte(line[start-1]) {
		start--
	}
	if line[end-1] == ':' && (start == 0 || line[start-1] != '"') {
		return ""
	}
	return line[start:i]
}

// scanInlinePEM scans a single-line PEM private key starting right after the
// BEGIN header. It never scans past another "-----BEGIN " header, so repeated
// headers remain linear.
func scanInlinePEM(line string, hdrEnd int, pgp bool) (end, read int, ok bool) {
	p := hdrEnd
	lastKeyEnd := 0
	for p < len(line) {
		sepStart := p
		sepEscNL := false
		for p < len(line) {
			if line[p] == ' ' || line[p] == '\t' || line[p] == '\r' {
				p++
				continue
			}
			if line[p] == '\\' {
				bs := 0
				for p+bs < len(line) && line[p+bs] == '\\' {
					bs++
				}
				if p+bs < len(line) && (line[p+bs] == 'n' || line[p+bs] == 'r') {
					p += bs + 1
					sepEscNL = true
					continue
				}
			}
			break
		}
		hadSep := p > sepStart
		if p >= len(line) {
			break
		}

		if strings.HasPrefix(line[p:], pemEndPrefix) {
			if endLen, ok := parsePEMFooter(line[p:]); ok {
				// Adjacent delimiters in a sample have no key material.
				return p + endLen, p + endLen, sepStart > hdrEnd
			}
			break
		}
		if strings.HasPrefix(line[p:], pemBeginPrefix) {
			break
		}

		// Inline armor headers (Proc-Type:, DEK-Info:, PGP headers) before body.
		if lastKeyEnd == 0 && hadSep && hasPEMArmorHeaderPrefix(line[p:], pgp) {
			p = skipInlineArmorHeader(line, p)
			continue
		}

		var r base64Run
		r, p = scanBase64(line, p)
		if r.n == 0 || p < len(line) && line[p] == '_' {
			break
		}
		allLower, allUpper := r.allLower(), r.allUpper()
		if r.n >= 16 && !allLower {
			lastKeyEnd = p
			continue
		}
		// Plain prose words after a space end inline scanning immediately.
		if hadSep && !sepEscNL && (allLower || (allUpper && lastKeyEnd == 0) || r.n < 4) {
			break
		}
		// A shorter truncated final chunk after an escaped newline when a key
		// body has already been seen.
		if lastKeyEnd > 0 && sepEscNL && !allLower && r.n >= 4 && isInlineKeyStop(line, p) {
			lastKeyEnd = p
			break
		}
	}

	if lastKeyEnd > 0 {
		return lastKeyEnd, max(p, lastKeyEnd), true
	}
	return 0, max(p, hdrEnd), false
}

func isInlineKeyStop(line string, p int) bool {
	if p >= len(line) {
		return true
	}
	switch line[p] {
	case '"', '\'', ',', '}', ']', ')', ';', '.':
		return true
	case '\\':
		bs := 0
		for p+bs < len(line) && line[p+bs] == '\\' {
			bs++
		}
		if p+bs < len(line) {
			c := line[p+bs]
			return c == '"' || c == '\'' || c == 'n' || c == 'r'
		}
	}
	return false
}

// skipInlineArmorHeader advances past a Proc-Type:/DEK-Info: (or PGP) header
// value on a single line, stopping at an escaped newline, quote, or PEM marker.
func skipInlineArmorHeader(line string, p int) int {
	limit := min(len(line), p+128)
	for p < limit {
		if line[p] == '"' || line[p] == '\'' || line[p] == '\r' {
			break
		}
		if line[p] == '\\' {
			bs := 0
			for p+bs < len(line) && line[p+bs] == '\\' {
				bs++
			}
			if p+bs < len(line) && (line[p+bs] == 'n' || line[p+bs] == 'r' || line[p+bs] == '"') {
				break
			}
		}
		if line[p] == '-' && (strings.HasPrefix(line[p:], pemBeginPrefix) || strings.HasPrefix(line[p:], pemEndPrefix)) {
			break
		}
		p++
	}
	return p
}

func parsePEMHeader(s string) (label string, end int, ok bool) {
	if !strings.HasPrefix(s, pemBeginPrefix) {
		return "", 0, false
	}
	return parsePEMLabel(s, len(pemBeginPrefix))
}

func parsePEMFooter(s string) (end int, ok bool) {
	if !strings.HasPrefix(s, pemEndPrefix) {
		return 0, false
	}
	_, end, ok = parsePEMLabel(s, len(pemEndPrefix))
	return end, ok
}

func parsePEMLabel(s string, start int) (label string, end int, ok bool) {
	limit := min(len(s), start+pemMaxLabel)
	i := start
	for i < limit && (isUpper(s[i]) || isDigit(s[i]) || s[i] == ' ') {
		i++
	}
	if i == start || s[start] == ' ' || s[i-1] == ' ' {
		return "", 0, false
	}
	if !strings.HasPrefix(s[i:], pemDashes) {
		return "", 0, false
	}
	label = s[start:i]
	if !strings.Contains(label, "PRIVATE KEY") {
		return "", 0, false
	}
	return label, i + len(pemDashes), true
}

func trimEOL(line string) int {
	n := len(line)
	if n > 0 && line[n-1] == '\n' {
		n--
	}
	if n > 0 && line[n-1] == '\r' {
		n--
	}
	return n
}

func isHorizSpaceOrCR(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != ' ' && s[i] != '\t' && s[i] != '\r' {
			return false
		}
	}
	return true
}

// trimPEMLead skips indentation and leading diff/quote marks (+ - > |),
// stopping before a PEM BEGIN/END marker (so a unified diff line such as
// "------END PRIVATE KEY-----" still strips its single leading '-').
func trimPEMLead(s string) int {
	i := 0
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '+', '>', '|':
			i++
		case '-':
			if strings.HasPrefix(s[i:], pemEndPrefix) || strings.HasPrefix(s[i:], pemBeginPrefix) {
				return i
			}
			i++
		default:
			return i
		}
	}
	return i
}

func hasPEMArmorHeaderPrefix(s string, pgp bool) bool {
	if strings.HasPrefix(s, "Proc-Type:") || strings.HasPrefix(s, "DEK-Info:") {
		return true
	}
	if pgp {
		return strings.HasPrefix(s, "Version:") || strings.HasPrefix(s, "Comment:") ||
			strings.HasPrefix(s, "Hash:") || strings.HasPrefix(s, "Charset:")
	}
	return false
}

// armorHeader returns where a header such as DEK-Info: starts in line, or -1.
func armorHeader(line string, pgp bool) int {
	for i := 0; i < len(line); i++ {
		if (i == 0 || !isNameByte(line[i-1])) && isUpper(line[i]) && hasPEMArmorHeaderPrefix(line[i:], pgp) {
			return i
		}
	}
	return -1
}

func isPGPChecksum(s string) bool {
	if len(s) != 5 || s[0] != '=' {
		return false
	}
	for i := 1; i < 5; i++ {
		c := s[i]
		if !isAlnum(c) && c != '+' && c != '/' {
			return false
		}
	}
	return true
}

// base64Run describes a stretch of base64 characters.
type base64Run struct {
	n                          int
	upper, lower, digit, other bool
}

func (r base64Run) allLower() bool { return r.lower && !r.upper && !r.digit && !r.other }
func (r base64Run) allUpper() bool { return r.upper && !r.lower && !r.digit && !r.other }
func (r base64Run) allDigit() bool { return r.digit && !r.lower && !r.upper && !r.other }

// scanBase64 reads base64 characters, with / also written as \/, and returns
// where they end.
func scanBase64(s string, i int) (base64Run, int) {
	var r base64Run
	for ; i < len(s); i++ {
		switch c := s[i]; {
		case isUpper(c):
			r.upper = true
		case isLower(c):
			r.lower = true
		case isDigit(c):
			r.digit = true
		case c == '+' || c == '/' || c == '=':
			r.other = true
		case c == '\\' && i+1 < len(s) && s[i+1] == '/':
			r.other = true
			i++
		default:
			return r, i
		}
		r.n++
	}
	return r, i
}

// isPEMBodyLine reports whether s can be a line of a key: base64, and not a
// word if it is short.
func isPEMBodyLine(s string, pgp bool) bool {
	if pgp && isPGPChecksum(s) {
		return true
	}
	body := strings.TrimRight(s, "=")
	r, end := scanBase64(s, 0)
	if body == "" || len(s)-len(body) > 2 || strings.Contains(body, "=") || end != len(s) {
		return false
	}
	switch {
	case len(s) >= 32:
		return true
	case len(s) >= 16:
		return !r.allLower()
	default:
		return len(s) >= 4 && !r.allLower() && !r.allUpper() && !r.allDigit()
	}
}
