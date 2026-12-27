package engine

import "strings"

// Authorization headers and bearer tokens.

func matchAuthorizationHeader(line string, from, at int, out []Finding) ([]Finding, int) {
	if lowerASCII(line[at]) == 'b' {
		return matchStandaloneBearer(line, from, at, out)
	}
	return matchAuthorization(line, from, at, out)
}

func matchStandaloneBearer(line string, from, at int, out []Finding) ([]Finding, int) {
	end := at + len("bearer")
	if end >= len(line) || (line[end] != ' ' && line[end] != '\t') {
		return out, end
	}
	if !startsAt(line, at) {
		return out, end
	}
	valStart := skipHSpace(line, end)
	if valStart >= len(line) {
		return out, end
	}
	// In HTTPie, "bearer" names the scheme. Keep the next flag visible.
	before := strings.TrimRight(line[:at], " \t\"'")
	if strings.HasSuffix(before, "--auth-type=") || strings.HasSuffix(before, "--auth-type") || strings.HasSuffix(before, "-A") {
		if line[valStart] == '\'' {
			valStart++ // '--auth=token' quotes the entire option
		}
		switch {
		case strings.HasPrefix(line[valStart:], "--auth="):
			valStart += len("--auth=")
		case strings.HasPrefix(line[valStart:], "-a"):
			valStart += 2
			if valStart < len(line) && line[valStart] == '=' {
				valStart++
			}
		}
		if valStart < len(line) && line[valStart] == '\'' {
			valStart++
		}
	}
	valEnd := scanHeaderCred(line, valStart)
	if valEnd <= valStart {
		return out, end
	}
	cred := line[valStart:valEnd]
	// A marker's hex digits must not make an ordinary prefix look
	// random. Still hide a prefix that is a credential on its own.
	candidate := cred
	for strings.HasSuffix(candidate, "]") {
		i := strings.LastIndexByte(candidate, '[')
		if i < 0 || !IsMarker(candidate[i:]) {
			break
		}
		candidate = candidate[:i]
	}
	if len(candidate) < 16 || !looksRandom(candidate) {
		return out, end // The bearer TokenExchangeService returned …
	}
	start, stop := inDefault(line, valStart, valEnd)
	if cred = line[start:stop]; len(cred) <= maxHarmlessLen && harmless(cred) {
		return out, end
	}
	return append(out, Finding{Start: start, End: stop}), valEnd
}

// opensList reports whether the header n has its values in the next lines, as a
// list in JSON or YAML. at is where its value would be.
func opensList(line string, n name, at int) bool {
	outer, _ := n.outer()
	if !startsLine(line, outer) {
		return false
	}
	rest := strings.TrimRight(line[at:], " \t\r")
	return rest == "[" || rest == "" && n.quote == 0
}

func matchAuthorization(line string, from, at int, out []Finding) ([]Finding, int) {
	end := at + len("authorization")
	if end < len(line) && isAlnum(line[end]) {
		return out, end
	}
	n := name{start: at, end: end}
	if i := at - len("proxy-"); i >= 0 && eqFold(line[i:at], "proxy-") {
		n.start = i
	}
	n.readQuote(line)
	if i, ok := n.pairValue(line); ok {
		if i == len(line) {
			return append(out, Finding{Start: end, End: end, opens: opensPair}), end
		}
		out, i = parseAuthValue(line, i, out)
		return out, max(i, end)
	}
	if at > 0 && isAlnum(line[at-1]) {
		i := at
		for i > 0 && at-i < maxPrefix && isAlnum(line[i-1]) {
			i--
		}
		if skipEscape(line, i, end) != at {
			return out, end
		}
	}

	pos := end
	k := countBackslashesForward(line, pos)
	if pos+k < len(line) && (line[pos+k] == '"' || line[pos+k] == '\'') {
		pos = pos + k + 1
	}
	pos = skipHSpace(line, pos)
	if pos >= len(line) {
		return out, end
	}
	switch line[pos] {
	case ':':
		if isColonExcluded(line, pos) {
			return out, end
		}
	case '=':
		if pos+1 < len(line) && line[pos+1] == '=' {
			return out, end
		}
	default:
		return out, end
	}
	pos = skipHSpace(line, pos+1)
	if opensList(line, n, pos) {
		return append(out, Finding{Start: end, End: end, opens: opensHeaders}), end
	}
	if pos >= len(line) {
		return out, end
	}

	// Handle array-wrapped headers such as "Authorization":["Bearer xxx"] and
	// Go http.Header %v output Authorization:[Bearer xxx].
	if line[pos] == '[' && markerLen(line[pos:]) == 0 {
		pos = skipHSpace(line, pos+1)
		for pos < len(line) && line[pos] != ']' {
			var next int
			out, next = parseAuthValue(line, pos, out)
			if next <= pos {
				break
			}
			pos = skipHSpace(line, next)
			if pos < len(line) && line[pos] == ',' {
				pos = skipHSpace(line, pos+1)
				continue
			}
			if pos > next && isCommonAuthScheme(line[pos:scanHeaderCred(line, pos)]) {
				continue // as Go prints a list
			}
			break
		}
		if pos < len(line) && line[pos] == ']' {
			pos++
		}
		return out, max(pos, end)
	}

	var next int
	out, next = parseAuthValue(line, pos, out)
	return out, max(next, end)
}

// parseAuthValue hides the credentials in the header value at line[pos:], which
// may be quoted, and returns the first position after it.
func parseAuthValue(line string, pos int, out []Finding) ([]Finding, int) {
	if pos >= len(line) {
		return out, pos
	}
	if k := countBackslashesForward(line, pos); pos+k < len(line) && (line[pos+k] == '"' || line[pos+k] == '\'') {
		end, after := scanQuoted(line, pos+k+1, line[pos+k], k)
		out, _ = parseCredentials(line[:end], skipHSpace(line[:end], pos+k+1), out)
		return out, after
	}
	return parseCredentials(line, pos, out)
}

var bearerTemplates = wordSet{"{token}", "{access-token}", "{access_token}", "{accesstoken}"}

func isBearerTemplate(line string, start, end int) bool {
	if end >= len(line) || line[end] != '}' || !bearerTemplates.has(line[start:end+1]) {
		return false
	}
	return end+1 == len(line) || isSpace(line[end+1]) || strings.IndexByte("\"'`],;)", line[end+1]) >= 0
}

func parseCredentials(line string, pos int, out []Finding) ([]Finding, int) {
	end := scanHeaderCred(line, pos)
	scheme := line[pos:end]
	switch {
	case eqFold(scheme, "digest"):
		return scanAuthParams(line, end, len(line), "response", out)
	case eqFold(scheme, "aws4-hmac-sha256"):
		return scanAuthParams(line, end, len(line), "signature", out)
	}
	hide := false
	if start := skipHSpace(line, end); start > end && start < len(line) && isAuthScheme(scheme) {
		// The word after one of these is the credential. After another word,
		// as in "Authorization: token missing for", it must look like one.
		credEnd := scanHeaderCred(line, start)
		if v, after, ok := quoted(line, start); ok && v.end < after {
			start, credEnd = v.start, v.end
		}
		// scanHeaderCred stops before the closing brace. Consume it as part
		// of the template so a list can continue with another credential.
		if line[start] == '{' && eqFold(scheme, "bearer") && isBearerTemplate(line, start, credEnd) {
			return out, credEnd + 1
		}
		if eqFold(scheme, "oauth") && strings.HasPrefix(line[start:], "oauth_") {
			return scanAuthParams(line, end, len(line), "oauth_signature", out) // OAuth 1.0
		}
		hide = isCommonAuthScheme(scheme) || eqFold(scheme, "oauth") && strings.IndexByte(line[start:credEnd], '=') < 0 || isOpaque(line[start:credEnd]) || IsMarker(line[start:credEnd])
		if hide || !isCredential(scheme) {
			pos, end = start, credEnd
		}
		if cred := line[pos:end]; cred == "-" || eqFold(scheme, "basic") && strings.HasPrefix(cred, "realm=") {
			return out, end // "Basic realm=…" is what a server asks for
		}
	}
	if !hide {
		hide = isOpaque(line[pos:end])
	}
	if v, isHarmless := literal(line, span{pos, end}); hide && !isHarmless && !isMessage(line, v) {
		out = append(out, Finding{Start: v.start, End: v.end})
	}
	return out, end
}

// looksRandom reports whether v, or the start of it, has a digit or capitals
// all over it, and is no URL.
func looksRandom(v string) bool {
	v = v[:min(len(v), maxHarmlessLen/2)]
	return (contentOf(v).digit || isMixedCase(v)) && !strings.Contains(v, "://")
}

func isOpaque(v string) bool { return isCredential(v) || len(v) >= 16 && !isLowerWords(v) }

func isAuthScheme(s string) bool {
	if len(s) > 24 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlpha(s[i]) && (i == 0 || s[i] != '-' && !isDigit(s[i])) {
			return false
		}
	}
	return s != ""
}

// isMessage reports whether the credential v is a word of a message, as in
// Authorization: Bearer token expired.
func isMessage(line string, v span) bool {
	s := line[v.start:v.end]
	if s == "based" {
		return strings.HasPrefix(line[v.end:], " auth")
	}
	return (messageWords.has(s) || eqFold(s, "token") || eqFold(s, "credentials") || eqFold(s, "header")) &&
		v.end+1 < len(line) && line[v.end] == ' ' && isLower(line[v.end+1])
}

func isCommonAuthScheme(s string) bool {
	return eqFold(s, "basic") || eqFold(s, "bearer") || eqFold(s, "ssws") || eqFold(s, "token") ||
		eqFold(s, "apikey") || eqFold(s, "api-key") || eqFold(s, "negotiate")
}

// scanAuthParams scans comma-separated key=value parameters for Digest and
// AWS4-HMAC-SHA256 headers and hides any parameter matching targetKey.
func scanAuthParams(line string, start, limit int, targetKey string, out []Finding) ([]Finding, int) {
	i := start
	for i < limit {
		for i < limit && (line[i] == ' ' || line[i] == '\t' || line[i] == ',') {
			i++
		}
		if i >= limit {
			break
		}
		keyStart := i
		for i < limit && (isAlnum(line[i]) || line[i] == '_' || line[i] == '-') {
			i++
		}
		keyEnd := i
		if keyEnd == keyStart {
			break
		}
		for i < limit && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= limit || line[i] != '=' {
			return out, keyStart
		}
		i++
		for i < limit && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= limit {
			break
		}
		vk := countBackslashesForward(line[:limit], i)
		vq := i + vk
		if vq < limit && (line[vq] == '"' || line[vq] == '\'') {
			vStart := vq + 1
			vEnd, nextI := scanQuoted(line[:limit], vStart, line[vq], vk)
			if eqFold(line[keyStart:keyEnd], targetKey) {
				val := line[vStart:vEnd]
				if val != "" && !IsMarker(val) && (len(val) > maxHarmlessLen || !harmless(val)) {
					out = append(out, Finding{Start: vStart, End: vEnd})
				}
			}
			i = nextI
		} else {
			vStart := i
			vEnd := scanAuthParamValue(line[:limit], vStart)
			if eqFold(line[keyStart:keyEnd], targetKey) {
				val := line[vStart:vEnd]
				if val != "" && !IsMarker(val) && (len(val) > maxHarmlessLen || !harmless(val)) {
					out = append(out, Finding{Start: vStart, End: vEnd})
				}
			}
			i = vEnd
		}
	}
	return out, i
}

// scanAuthParamValue scans an unquoted Digest or AWS4 parameter value, keeping
// semicolons (used in AWS4 SignedHeaders=host;x-amz-date) and stopping at commas.
func scanAuthParamValue(line string, start int) int {
	n := len(line)
	for i := start; i < n; {
		c := line[i]
		if isSpace(c) || c == ',' || c == '"' {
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
			if (j-i)%2 == 1 && (isEscapedDelimiter(line, j) || j < n && (line[j] == '"' || line[j] == '\'')) {
				return i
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
		}
		i++
	}
	return n
}

func scanHeaderCred(line string, start int) int {
	n := len(line)
	end := n
	i := scanTemplatePrefix(line, start)
	for i < n {
		c := line[i]
		if isSpace(c) || c == '"' || c == ',' || c == ';' {
			end = i
			break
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
			if (j-i)%2 == 1 && (isEscapedDelimiter(line, j) || j < n && (line[j] == '"' || line[j] == '\'')) {
				end = i
				goto done
			}
			i = j
			continue
		case '\x1b':
			if skipColor(line, i+1, n) > i+1 {
				end = i
				goto done
			}
		case '\'', '`', ')', ']', '}', '>':
			if i+1 >= n || !isWord(line[i+1]) {
				end = i
				goto done
			}
		}
		i++
	}
done:
	if end > start && line[end-1] == '.' && (end == n || isSpace(line[end])) {
		if end-1 == start || line[end-2] != '.' {
			end--
		}
	}
	return end
}

// isLowerWords reports whether s consists only of lower-case ASCII letters and
// word separators ('-' or '_'), such as "authentication-mechanism".
func isLowerWords(s string) bool {
	if len(s) == 0 || !isLower(s[0]) || !isLower(s[len(s)-1]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isLower(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}
