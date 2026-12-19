package engine

import "strings"

// Passwords in URLs: scheme://user:password@host.

func matchURLPassword(line string, from, at int, out []Finding) ([]Finding, int) {
	alen := 3
	if at+5 <= len(line) && line[at:at+5] == `:\/\/` {
		alen = 5
	}
	authStart := at + alen
	if authStart >= len(line) {
		return out, authStart
	}

	firstColon := -1
	lastAt := -1
	n := len(line)
	i := authStart
	for i < n {
		c := line[i]
		if c == '\'' && firstColon >= 0 && lastAt < 0 && i+1 < n && isWord(line[i+1]) {
			i++ // in a password
			continue
		}
		if c == '$' {
			if j := scanTemplatePrefix(line, i); j > i {
				i = j
				continue
			}
		}
		if isSpace(c) || c == '"' || c == '\'' || c == '`' || c == '/' || c == '?' || c == '#' || c == '<' || c == '>' {
			break
		}
		if c == '[' && strings.HasPrefix(line[i:], Marker) {
			i += len(Marker)
			continue
		}
		switch c {
		case '\\':
			j := i + 1
			for j < n && line[j] == '\\' {
				j++
			}
			if (j-i)%2 == 1 {
				if j < n && (line[j] == '/' || line[j] == '"' || line[j] == '\'') {
					goto done
				}
				if isEscapedDelimiter(line, j) {
					goto done
				}
				if j+5 <= n && line[j] == 'u' && (eqFold(line[j+1:j+5], "003c") || eqFold(line[j+1:j+5], "003e")) {
					goto done
				}
			}
			i = j
			continue
		case '\x1b':
			if skipColor(line, i+1, n) > i+1 {
				goto done
			}
		case ';', '&', ',':
			// host:80,name=… goes on after the URL, user:pa,ss=word@ does not.
			inPassword := lastAt < 0 && firstColon >= 0 && !isNumeric(line[firstColon+1:min(i, firstColon+8)])
			if !inPassword && hasNameEqAfter(line, i+1, c == ';') {
				goto done
			}
		case ':':
			if firstColon < 0 {
				firstColon = i
			}
		case '@':
			lastAt = i
		}
		i++
	}
done:
	authEnd := i
	resume := authEnd
	// If the authority ended at '/' or '\/' immediately after ':', back up one
	// byte so a following "://" or ":\/\/" is not skipped.
	if resume > authStart && line[resume-1] == ':' {
		resume--
	}

	// Require a scheme character right before "://".
	if at == 0 || !isAlnum(line[at-1]) {
		return out, max(resume, authStart)
	}
	if lastAt < 0 || firstColon < 0 || firstColon >= lastAt {
		return out, max(resume, authStart)
	}
	host := line[lastAt+1 : authEnd]
	if len(host) == 0 || !isValidHostStart(host[0]) || isImageDigest(host) {
		return out, max(resume, authStart)
	}
	if firstColon+1 == lastAt {
		return out, max(resume, authStart)
	}
	passStart, passEnd := inDefault(line, firstColon+1, lastAt)
	pass := line[passStart:passEnd]
	if pass == Marker || (len(pass) <= maxHarmlessLen && harmless(pass)) {
		return out, max(resume, authStart)
	}
	out = append(out, Finding{Start: passStart, End: passEnd})
	return out, max(resume, authStart)
}

func isValidHostStart(c byte) bool {
	return isAlnum(c) || c == '[' || c == '$' || c == '{'
}

func isImageDigest(host string) bool {
	return hasPrefixFold(host, "sha256:") || hasPrefixFold(host, "sha512:") ||
		hasPrefixFold(host, "sha384:") || hasPrefixFold(host, "sha1:") ||
		hasPrefixFold(host, "md5:") || hasPrefixFold(host, "blake2b:")
}

func hasPrefixFold(s, lower string) bool {
	return len(s) >= len(lower) && eqFold(s[:len(lower)], lower)
}
