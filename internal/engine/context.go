package engine

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// Secrets that only the text around them gives away.

func contextDetectors() []detector {
	return []detector{
		{
			id: "json-log", fold: true, match: Rules{}.matchJSONLog,
			anchors: []string{
				`"args"`, `"command"`,
				`,"name"`, ` "name"`, "\t\"name\"", "\r\"name\"",
				`,"key"`, ` "key"`, "\t\"key\"", "\r\"key\"",
			},
		},
		{id: "named-value", anchors: nameAnchors, fold: true, match: matchNamedValue},
		{id: "credential-field", anchors: credentialAnchors, fold: true, match: matchCredentialField},
		{id: "one-time-code", anchors: codeAnchors, fold: true, match: matchNamedValue},
		{id: "one-time-code-in-text", anchors: []string{"code is"}, fold: true, match: matchCodeSentence},
		{id: "foreign-name", anchors: foreignNames, match: matchForeignName},
		{id: "authorization-header", anchors: []string{"authorization", "bearer"}, fold: true, match: matchAuthorizationHeader},
		{id: "query-credential", anchors: []string{"?auth=", "&auth=", "&amp;auth=", `\u0026auth=`, "sig="}, fold: true, match: matchQueryCredential},
		{id: "query-code", anchors: []string{"?code=", "&code=", "&amp;code=", `\u0026code=`}, fold: true, match: matchQueryCode},
		{id: "url-password", anchors: []string{"://", `:\/\/`}, match: matchURLPassword},
		{id: "cookie", anchors: []string{"cookie"}, fold: true, match: matchCookie},
		{id: "django-debug", anchors: []string{"csrfmiddlewaretoken", "csrftoken", "sessionid"}, fold: true, match: matchDjangoRow},
		{id: "session-id", anchors: []string{"session", "sid=", "sid:", `sid"`}, fold: true, match: matchSessionID},
		{id: "bundler-credentials", anchors: []string{"BUNDLE_"}, match: matchBundler},
		{id: "curl-credentials", anchors: []string{"curl ", "-u ", "--user", "--proxy-user", "--oauth2-bearer"}, match: matchCurl},
		{id: "mysql-dsn", anchors: []string{"@tcp(", "@tcp6(", "@unix("}, match: matchMySQLDSN},
		{id: "secret-url", anchors: secretURLHosts(), match: matchSecretURL},
		{id: "password-share-link", anchors: shareHosts, fold: true, match: matchShareLink},
		{id: "link-token", anchors: []string{"password/", "password-reset/", "password_reset/", "hooks/", "hook/"}, fold: true, match: matchLinkToken},
		{id: "signed-url", anchors: []string{"signature=", "x-amz-security-token=", "sig="}, fold: true, match: matchSignedURL},
		{id: "encoded-url-password", anchors: []string{"%3a%2f%2f", "%253a%252f%252f"}, fold: true, match: matchEncodedURL},
		{id: "encoded-secret", anchors: []string{"ZXlK", "LS0tLS1CRUdJTi", "BEGIN%20", "BEGIN+"}, match: matchEncoded},
		{id: "aws-session-token", anchors: []string{"IQoJb3JpZ2luX2Vj"}, match: matchAWSSessionToken},
		{id: "key-material", anchors: []string{"fernet(", "fernet key", "aes-128 key", "aes-192 key", "aes-256 key"}, fold: true, match: matchKeyMaterial},
		{id: "pkcs12", anchors: []string{"IBAzCC"}, match: matchPKCS12},
		{id: "putty-key", anchors: []string{"Private-Lines:", "Private-MAC:"}, match: matchPuTTY},
	}
}

// matchQueryCode only looks at query parameters. A plain code field
// could just as easily be a status or error code.
func matchQueryCode(line string, from, at int, out []Finding) ([]Finding, int) {
	// All anchors end with '='.
	start := at + strings.IndexByte(line[at:], '=') + 1
	size := opaqueLength(line[start:])
	if size == 0 {
		return out, start
	}
	end := start + size
	// Don't mask just the start of a longer or percent-encoded value.
	if !opaqueBoundary(line, end) {
		return out, start
	}
	return append(out, Finding{Start: start, End: end}), end
}

// matchCookie reads Cookie: and Set-Cookie: headers, also as a JSON field or as
// Go prints a header map. Names stay, and so do values that are plain words.
func matchCookie(line string, from, at int, out []Finding) ([]Finding, int) {
	n := name{start: at, end: at + len("cookie")}
	set := at >= 4 && eqFold(line[at-4:at-1], "set") && (line[at-1] == '-' || line[at-1] == '_')
	if set {
		n.start -= 4
	}
	if !startsAt(line, n.start) || n.start > 0 && line[n.start-1] == '-' || n.end < len(line) && isNameByte(line[n.end]) {
		return matchNamedValue(line, from, at, out) // sgcookie, cookie2
	}
	// A dotted cookie field can also contain a full Cookie header.
	if !set && at > from && line[at-1] == '.' {
		out, _ = matchNamedValue(line, from, at, out)
	}
	n.readQuote(line)
	if i, ok := n.pairValue(line); ok {
		if i == len(line) {
			return append(out, Finding{Start: n.end, End: n.end, opens: opensPair}), n.end
		}
		if v, after, ok := quoted(line, i); ok {
			out, _ = cookies(line[:v.end], v.start, set, false, out)
			return out, after
		}
		return cookies(line, i, set, false, out)
	}
	_, i := n.outer()
	if i = skipHSpace(line, i); i == len(line) || line[i] != ':' && line[i] != '=' {
		return out, n.end
	}
	i = skipHSpace(line, i+1)
	if opensList(line, n, i) {
		return append(out, Finding{Start: n.end, End: n.end, opens: opensHeaders}), n.end
	}
	list := i < len(line) && line[i] == '['
	if list {
		i = skipHSpace(line, i+1)
	}
	if _, after, ok := quoted(line, i); !ok {
		return cookies(line, i, set, list, out)
	} else {
		for ok {
			var v span
			v, after, ok = quoted(line, i)
			if !ok {
				break
			}
			out, _ = cookies(line[:v.end], v.start, set, false, out)
			if i = skipHSpace(line, after); !list || i == len(line) || line[i] != ',' {
				break
			}
			i = skipHSpace(line, i+1)
		}
		return out, max(after, i)
	}
}

var cookieAttributes = wordSet{"path", "domain", "expires", "max-age", "samesite", "priority",
	"_ga", "_gid", "_gat", "_fbp", "_gcl_au", "optanonconsent", "timezone", "tz", "lang", "language", "locale", "theme", "currency", "country", "consent", "cookie_consent", "cookieconsent"} // and settings

// cookies hides the values in name=value; name=value at line[i:]. In a list
// the headers follow each other without a separator.
func cookies(line string, i int, set, list bool, out []Finding) ([]Finding, int) {
	for {
		i = skipHSpace(line, i)
		start := i
		for i < len(line) && (isNameByte(line[i]) || strings.IndexByte("!#$%&*+^|~", line[i]) >= 0) {
			i++
		}
		name := line[start:i]
		if name != "" && i < len(line) && line[i] == '=' {
			v, after, ok := quoted(line, i+1)
			if !ok {
				v.start, v.end = i+1, scanTemplatePrefix(line, i+1)
				for v.end < len(line) && !isSpace(line[v.end]) && strings.IndexByte(`;"'\,])}>`, line[v.end]) < 0 {
					if size := markerLen(line[v.end:]); size != 0 {
						v.end += size - 1
					}
					v.end++
				}
				after = v.end
			}
			i = after
			if v, isHarmless := literal(line, v); !isHarmless && !cookieAttributes.has(name) && isCookieSecret(name, line[v.start:v.end]) {
				out = append(out, Finding{Start: v.start, End: v.end})
			}
		} else if !set && !list {
			// A cookie that is not name=value: go on if another one follows.
			for i < len(line) && !isSpace(line[i]) && strings.IndexByte(`;"'\,`, line[i]) < 0 {
				i++
			}
			if i == start || i == len(line) || line[i] != ';' {
				return out, i
			}
		} else if name == "" {
			return out, i
		}
		j := skipHSpace(line, i)
		if j < len(line) && (line[j] == ';' || list && line[j] == ',') {
			j++
		} else if !list || j == i {
			return out, i
		}
		i = j
	}
}

func isCookieSecret(name, v string) bool {
	if len(v) < 6 {
		return false
	}
	if c, _ := classify(name); c.likely() || hasSuffixFold(name, "session") || hasSuffixFold(name, "sessionid") || hasSuffixFold(name, "sessid") {
		return true
	}
	for i := 0; i < len(v); i++ {
		if !isAlpha(v[i]) && v[i] != '-' && v[i] != '_' && v[i] != '.' {
			return true
		}
	}
	return len(v) >= 20 && isMixedCase(v)
}

// quoted returns what is in the quotes that open at i, if any do, and the
// position after them.
func quoted(line string, i int) (v span, after int, ok bool) {
	k := countBackslashesForward(line, i)
	if i+k >= len(line) || line[i+k] != '"' && line[i+k] != '\'' {
		return v, i, false
	}
	start := i + k + 1
	end, after := scanQuoted(line, start, line[start-1], k)
	return span{start, end}, after, true
}

// matchCurl reads the arguments of curl that take a password or cookies. When
// a command goes on over several lines, only a line that starts with the
// option is recognized.
func matchCurl(line string, from, at int, out []Finding) ([]Finding, int) {
	if line[at] == '-' {
		if !startsLine(line, at) {
			return out, at + 2
		}
	} else if at > 0 && isNameByte(line[at-1]) {
		return out, at + len("curl")
	}
	continued := line[at] == '-'
	i := at
	if !continued {
		i += len("curl ")
	}
	for {
		i = skipHSpace(line, i)
		if i >= len(line) || strings.IndexByte("|;&)`#\\", line[i]) >= 0 {
			return out, i
		}
		end := argumentEnd(line, i)
		if end == i {
			return out, i
		}
		option, value := curlOption(line[i:end])
		if option == 0 {
			i = end
			continue
		}
		value += i
		i = skipHSpace(line, value)
		end = argumentEnd(line, i)
		switch option {
		case 'b':
			v, _, ok := quoted(line, i)
			if !ok {
				v = span{i, end}
			}
			out, _ = cookies(line[:v.end], v.start, false, false, out)
		case 't':
			out, _ = hideArgument(line, i, out)
		default:
			out = hideUser(line, i, end, continued, out)
		}
		i = end
	}
}

// argumentEnd returns the end of the shell argument at i, which can have quoted
// parts. A quote that closes what the command itself is in ends it.
func argumentEnd(line string, i int) int {
	return argumentEndUntil(line, i, "")
}

func argumentEndUntil(line string, i int, stops string) int {
	for i < len(line) && !isSpace(line[i]) && strings.IndexByte(stops, line[i]) < 0 {
		if j := scanTemplatePrefix(line, i); j > i {
			i = j
			continue
		}
		if v, after, ok := quoted(line, i); ok {
			if v.start == len(line) || isSpace(line[v.start]) || strings.IndexByte(",;)}]\\", line[v.start]) >= 0 {
				return i
			}
			if i = after; v.end == len(line) {
				i = v.start // the quote is never closed
			}
			continue
		}
		if k := countBackslashesForward(line, i); k > 0 {
			if i += k; i == len(line) || line[i] == 'n' || line[i] == 'r' {
				return i - 1 // a line break, also when escaped
			}
			if k%2 == 1 && (strings.IndexByte(stops, line[i]) >= 0 || line[i] == ' ' && i+1 < len(line) && isWord(line[i+1])) {
				i++
			}
			continue
		}
		if !isSpace(line[i]) {
			i++
		}
	}
	return i
}

// hideUser hides the password in user:password at line[i:end], or the user if
// there is no password, as a token can be given that way.
func hideUser(line string, i, end int, numeric bool, out []Finding) []Finding {
	literal := i < len(line) && line[i] == '\'' // a $ in it is no variable
	whole := unquote(line, i, end)
	i, end = whole.start, whole.end
	colon := i
	for {
		if j := scanTemplatePrefix(line, colon); j > colon {
			colon = j
			continue
		}
		if colon >= end {
			return out
		}
		if line[colon] == ':' {
			break
		}
		colon++
	}
	user, pass := unquote(line, i, colon), unquote(line, colon+1, end)
	v := pass
	if v.start >= v.end {
		v = user
	}
	literal = literal || v.start > 0 && line[v.start-1] == '\''
	v.start, v.end = inDefault(line, v.start, max(v.start, v.end))
	s := line[v.start:v.end]
	if strings.ContainsAny(s, `"'`) {
		v = span{i, end} // quotes in odd places, such as us"er:pa"ss
	}
	if s == "" || s[0] == '$' && !literal || line[i] == '<' || s[0] == '<' || numeric && isNumeric(s) || len(s) <= maxHarmlessLen && harmless(s) {
		return out
	}
	return append(out, Finding{Start: v.start, End: v.end})
}

// unquote returns line[i:end] without the quotes, if it is in one pair of them.
func unquote(line string, i, end int) span {
	if v, after, ok := quoted(line, i); ok && after == end && v.end < after {
		return v
	}
	return span{i, end}
}

// matchSessionID hides session cookies where they stand alone, as in URLs:
// /cart;jsessionid=1A2B3C. Other names of sessions are also used for ids that
// are no secret, so the value must look generated.
func matchSessionID(line string, from, at int, out []Finding) ([]Finding, int) {
	start := at
	for start < len(line) && isWord(line[start]) {
		start++
	}
	if name := line[:start]; start == len(line) || line[start] != '=' || !hasSuffixFold(name, "jsessionid") && !hasSuffixFold(name, "phpsessid") {
		return matchNamedValue(line, from, at, out)
	}
	start++
	end := start
	for end < len(line) && (isWord(line[end]) || strings.IndexByte("-.,!", line[end]) >= 0) {
		end++
	}
	if end-start < 10 {
		return out, end
	}
	return append(out, Finding{Start: start, End: end}), end
}

// matchBundler hides what Ruby's Bundler sends to a private gem server, as in
// BUNDLE_GEMS__EXAMPLE__COM=user:password. The name is the host, with two
// underscores for each dot.
func matchBundler(line string, from, at int, out []Finding) ([]Finding, int) {
	n := name{start: at, end: at}
	for n.end < len(line) && isWord(line[n.end]) {
		n.end++
	}
	if !startsAt(line, at) || !strings.Contains(line[at:n.end], "__") {
		return out, n.end
	}
	n.readQuote(line)
	_, i := n.outer()
	if i = skipHSpace(line, i); i == len(line) || line[i] != ':' && line[i] != '=' {
		return out, n.end
	}
	i = skipHSpace(line, i+1)
	v, _, ok := quoted(line, i)
	if !ok {
		v = span{i, scanUnquoted(line, i)}
	}
	v, isHarmless := literal(line, span{v.start, max(v.start, v.end)})
	if isEncrypted(line[v.start:v.end]) {
		return out, v.end
	}
	if isHarmless || isPlaceholder(line, v.start) {
		return out, n.end
	}
	return append(out, Finding{Start: v.start, End: v.end}), v.end
}

// matchMySQLDSN hides the password in user:password@tcp(host:3306)/db, as Go's
// MySQL driver writes it.
func matchMySQLDSN(line string, from, at int, out []Finding) ([]Finding, int) {
	start := at
	for start > from && !isSpace(line[start-1]) && strings.IndexByte("\"'`", line[start-1]) < 0 {
		start--
	}
	if i := strings.Index(line[start:at], "://"); i >= 0 {
		start += i + len("://") // mysql://
	}
	colon := strings.IndexByte(line[start:at], ':')
	if colon < 1 {
		return out, at + 1
	}
	v, isHarmless := literal(line, span{start + colon + 1, at})
	if isHarmless {
		return out, at + 1
	}
	return append(out, Finding{Start: v.start, End: v.end}), at + 1
}

// secretURLs are addresses with a secret in the path: webhooks, at which anyone
// who has them can post, and services that take their key that way.
var secretURLs = []struct{ host, path string }{
	{"hooks.slack.com", "/services/"},
	{"hooks.slack.com", "/workflows/"},
	{"hooks.slack.com", "/triggers/"},
	{"discord.com", "/api/webhooks/"},
	{"discordapp.com", "/api/webhooks/"},
	{".webhook.office.com", "/webhookb2/"},
	{"hooks.zapier.com", "/hooks/catch/"},
	{".tines.com", "/webhook/"},
	{"chat.googleapis.com", "/v1/spaces/"},
	{".g.alchemy.com", "/v2/"},
	{".infura.io", "/v3/"},
	{".infura.io", "/ws/v3/"},
	{"logs-01.loggly.com", "/inputs/"},
	{"hook.eu1.make.com", "/"},
	{"hook.eu2.make.com", "/"},
	{"hook.us1.make.com", "/"},
	{"hook.us2.make.com", "/"},
}

func secretURLHosts() (hosts []string) {
	for i, w := range secretURLs {
		if i == 0 || w.host != secretURLs[i-1].host {
			hosts = append(hosts, w.host)
		}
	}
	return hosts
}

// matchLinkToken hides what makes a link to reset a password or to a webhook
// secret: https://example.com/reset-password/q7Rm2vLp9Xk4.
func matchLinkToken(line string, from, at int, out []Finding) ([]Finding, int) {
	i := at + strings.IndexByte(line[at:], '/') + 1
	if path := line[max(0, at-maxHarmlessLen):at]; !isURLPath(path) { // import … from "./hooks/useOAuth2Callback"
		return out, i
	}
	start := at
	for start > 0 && at-start < maxPrefix && isNameByte(line[start-1]) {
		start--
	}
	hook := hasSuffixFold(line[:i], "hook/") || hasSuffixFold(line[:i], "hooks/")
	if start == 0 || line[start-1] != '/' || !hook && !strings.Contains(strings.ToLower(line[start:i]), "reset") {
		return out, i
	}
	for {
		end := i
		for end < len(line) && isBase64URL(line[end]) {
			end++
		}
		if isRandom(line[i:end], hook) {
			out = append(out, Finding{Start: i, End: end})
		}
		if i = end + 1; end >= len(line) || line[end] != '/' {
			return out, end
		}
	}
}

// isURLPath reports whether the word that before ends with is a URL, or a path
// from the root as in the log of a web server.
func isURLPath(before string) bool {
	word := before[strings.LastIndexAny(before, " \t\"'`=(<>,")+1:]
	return strings.HasPrefix(word, "/") || strings.Contains(word, "://") || len(word) == maxHarmlessLen
}

// afterURLPath matches a literal path, including JSON-escaped slashes.
func afterURLPath(line string, i int, path string) int {
	for j := range len(path) {
		if path[j] == '/' {
			i += countBackslashesForward(line, i)
		}
		if i >= len(line) || line[i] != path[j] {
			return -1
		}
		i++
	}
	return i
}

func matchSecretURL(line string, from, at int, out []Finding) ([]Finding, int) {
	for _, w := range secretURLs {
		i := at + len(w.host)
		if !strings.HasPrefix(line[at:], w.host) || w.host[0] != '.' && !startsAt(line, at) {
			continue
		}
		i = afterURLPath(line, i, w.path)
		if i < 0 {
			continue
		}
		end := urlEnd(line, i)
		rest := strings.TrimRight(line[i:end], `\/`)
		ids := strings.IndexByte(rest, '/') > 0 || len(rest) >= 32
		if w.host == "chat.googleapis.com" {
			ids = strings.Contains(rest, "key=")
		}
		first := rest
		if i := strings.IndexAny(rest, `\/?`); i >= 0 {
			first = rest[:i]
		}
		if w.path == "/" { // of Make, which has other paths too
			ids = len(first) >= 32
		}
		if ids && (isWord(rest[0]) || rest[0] == '-') && !isExampleID(first) && !isMask(rest[strings.LastIndexByte(rest, '/')+1:]) {
			out = append(out, Finding{Start: i, End: i + len(strings.TrimRight(line[i:end], ":."))}) // of the sentence
		}
		return out, end
	}
	return out, at + 1
}

// isExampleID reports whether s stands for an id in documentation, such as
// YOUR_CUSTOMER_TOKEN or your-api-key.
func isExampleID(s string) bool {
	return hasPrefixFold(s, "your") && isName(strings.ToLower(s))
}

// urlEnd returns the end of the URL that goes on at i.
func urlEnd(line string, i int) int {
	for i < len(line) {
		switch j := scanTemplatePrefix(line, i); {
		case j > i:
			i = j
			continue
		case line[i] == '[' && markerLen(line[i:]) != 0:
			i += markerLen(line[i:])
			continue
		case strings.HasPrefix(line[i:], ",&"):
		case isSpace(line[i]) || strings.IndexByte("\"'`<>)]},", line[i]) >= 0:
			return i
		case line[i] == '\\':
			j := i + countBackslashesForward(line, i)
			if j == len(line) || line[j] != '/' && !strings.HasPrefix(line[j:], "u0026") {
				return i
			}
			i = j
		}
		i++
	}
	return i
}

var (
	signatures     = wordSet{"x-amz-signature", "x-amz-security-token", "x-goog-signature"}
	signatureOf    = wordSet{"signature", "sig"}
	signedURLNames = wordSet{"expires", "key-pair-id", "awsaccesskeyid", "se", "sv"}
)

// matchSignedURL hides what makes a URL grant access to a file: a signature in
// its query.
func matchSignedURL(line string, from, at int, out []Finding) ([]Finding, int) {
	start, end := queryBounds(line, from, at)
	if query := strings.IndexByte(line[start:end], '?'); query >= 0 {
		return hideSignatures(line, start+query+1, end, false, out), end
	}
	// A shared access signature of Azure can stand alone, sv=…&sig=…, or in a
	// connection string, between semicolons.
	for start < end {
		part := 0
		for start+part < end && (line[start+part] != ';' || strings.HasSuffix(line[start:start+part], "&amp")) {
			part++
		}
		if i := strings.Index(line[start:start+part], "sv="); i >= 0 && startsAt(line, start+i) {
			out = hideSignatures(line, signatureStart(line, start, start+i), start+part, false, out)
		}
		start += part + 1
	}
	return out, end
}

func queryBounds(line string, from, at int) (int, int) {
	start := at
	for start > from && !isSpace(line[start-1]) && strings.IndexByte("\"'`<>", line[start-1]) < 0 {
		start--
	}
	end := urlEnd(line, at)
	// Shell commands can escape separators as \&. Keep scanning the
	// same query so later parameters retain the path and question mark.
	for strings.HasPrefix(line[end:], `\&`) {
		end = urlEnd(line, end+2)
	}
	return start, end
}

// Keep a separate resume position so an early auth= cannot suppress a
// later signed URL finding when the two see different URL boundaries.
func matchQueryCredential(line string, from, at int, out []Finding) ([]Finding, int) {
	start, end := queryBounds(line, from, at)
	url, _, _ := strings.Cut(line[start:end], "#")
	path, _, ok := strings.Cut(url, "?")
	// A logged relative link can consist of the query alone.
	if !ok {
		return out, end
	}
	return hideSignatures(line, start+len(path)+1, start+len(url), true, out), end
}

// encodedCredential checks for an opaque percent-encoded value without
// copying the decoded credential or losing its original byte offsets.
func encodedCredential(s string) bool {
	if len(s) < 18 || !strings.Contains(s, "%") {
		return false
	}
	var seen [256]bool
	var upper, lower bool
	size, unique := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			if i+3 > len(s) {
				return false
			}
			var b [1]byte
			if _, err := hex.Decode(b[:], []byte(s[i+1:i+3])); err != nil {
				return false
			}
			c = b[0]
			i += 2
		} else if !isAlnum(c) && !strings.ContainsRune("-._~+/=!*", rune(c)) {
			return false
		}
		if c <= ' ' || c > 126 {
			return false
		}
		size++
		upper = upper || isUpper(c)
		lower = lower || isLower(c)
		if !seen[c] {
			seen[c] = true
			unique++
		}
	}
	return size >= 16 && upper && lower && unique >= 8
}

// signatureStart returns where the parameters start of which one is at i:
// their order is not fixed, so that se=…&sig=… may stand before it.
func signatureStart(line string, from, i int) int {
	for {
		j := i
		if strings.HasSuffix(line[from:j], "&amp;") {
			j -= len("&amp;")
		} else if j > from && line[j-1] == '&' {
			j--
		} else {
			return i
		}
		for j > from && line[j-1] != '=' && line[j-1] != '&' {
			j--
		}
		if j == from || line[j-1] != '=' {
			return i
		}
		for j--; j > from && (isAlnum(line[j-1]) || line[j-1] == '-'); j-- {
		}
		i = j
	}
}

// hideSignatures hides what signs a URL in its parameters, line[start:end].
func hideSignatures(line string, start, end int, encodedOnly bool, out []Finding) []Finding {
	signed := false
	for _, hide := range []bool{false, true} {
		for i := start; i < end; {
			name := i
			for i < end && (isAlnum(line[i]) || line[i] == '-') {
				i++
			}
			key := line[name:i]
			value := i + 1
			for i < end && line[i] != '&' && (line[i] != '\\' || i+1 < end && line[i+1] == '/') {
				i++
			}
			switch {
			case value >= i || line[value-1] != '=':
			case !hide:
				signed = signed || signedURLNames.has(key)
			case encodedOnly:
				if (eqFold(key, "auth") || !signed && eqFold(key, "sig")) && encodedCredential(line[value:i]) {
					out = append(out, Finding{Start: value, End: i})
				}
			case signatures.has(key) || signed && signatureOf.has(key):
				if v := strings.TrimRight(line[value+markerLen(line[value:i]):i], "."); len(v) > maxHarmlessLen || !harmless(v) {
					out = append(out, Finding{Start: value, End: i})
				}
			}
			// The separator can be &, \&, &amp; or \u0026.
			switch {
			case strings.HasPrefix(line[i:end], `\&`):
				i += 2
			case strings.HasPrefix(line[i:end], "&amp;"):
				i += len("&amp;")
			case strings.HasPrefix(line[i:end], `\u0026`):
				i += len(`\u0026`)
			default:
				i++
			}
		}
	}
	return out
}

// matchEncodedURL hides the password in a URL that is a parameter of another
// one: postgres%3A%2F%2Fuser%3Apassword%40host, or encoded twice.
func matchEncodedURL(line string, from, at int, out []Finding) ([]Finding, int) {
	percent := "%"
	if line[at+1:at+3] == "25" {
		percent = "%25"
	}
	i := at + 3*(len(percent)+2)
	start, end := -1, -1
	for i < len(line) && !isSpace(line[i]) && strings.IndexByte(`"'&\/`, line[i]) < 0 {
		c, n := line[i], 1
		if c == '%' && strings.HasPrefix(line[i:], percent) && len(line)-i >= len(percent)+2 {
			n = len(percent) + 2
			switch code := line[i+len(percent) : i+n]; {
			case code == "40":
				c = '@'
			case eqFold(code, "3a"):
				c = ':'
			case eqFold(code, "2f"), eqFold(code, "3f"), eqFold(code, "23"):
				c = '/'
			case start == i && (code == "24" || eqFold(code, "3c") || eqFold(code, "7b") || eqFold(code, "5b")):
				return out, i // a variable, a placeholder or a marker
			}
		}
		if c == '/' {
			break
		}
		if c == ':' && start < 0 {
			start = i + n
		}
		if c == '@' {
			end = i
			if strings.HasPrefix(line[i+n:], "sha256") {
				return out, i // an image
			}
		}
		i += n
	}
	if start < 0 || end <= start || IsMarker(line[start:end]) {
		return out, i
	}
	return append(out, Finding{Start: start, End: end}), i
}

// matchEncoded finds private keys and JSON Web Tokens that are encoded as a
// whole: in base64, as in a Kubernetes Secret, or in a URL.
func matchEncoded(line string, from, at int, out []Finding) ([]Finding, int) {
	if line[at] == 'B' {
		start := at
		for start > from && line[start-1] == '-' {
			start--
		}
		end := at
		for end < len(line) && (isWord(line[end]) || strings.IndexByte("%+-=/.", line[end]) >= 0) {
			end++
		}
		if at-start < 5 || !strings.Contains(line[at:min(end, at+pemMaxLabel)], "PRIVATE") {
			return out, end
		}
		return append(out, Finding{Start: start, End: end}), end
	}
	var head [1024]byte // the start without escapes, in the standard alphabet
	n, end := 0, at
	for end < len(line) {
		c := line[end]
		if c == '\\' && end+1 < len(line) && line[end+1] == '/' {
			end++
			c = '/'
		}
		switch c {
		case '-':
			c = '+'
		case '_':
			c = '/'
		}
		if !isAlnum(c) && c != '+' && c != '/' {
			break
		}
		if n < len(head) {
			head[n] = c
			n++
		}
		end++
	}
	if !startsAt(line, at) || n < 60 {
		return out, end
	}
	for end < len(line) && line[end] == '=' {
		end++
	}
	var buf [len(head) / 4 * 3]byte
	n, _ = base64.StdEncoding.Decode(buf[:], head[:n/4*4])
	decoded := buf[:n]
	if line[at] == 'L' {
		if !bytes.Contains(decoded, []byte("PRIVATE KEY")) {
			return out, end
		}
		f := Finding{Start: at, End: end}
		if end == trimEOL(line) && line[end-1] != '=' {
			f.opens = opensEncoded // base64 wraps its output
		}
		return append(out, f), end
	}
	// eyJ4N is {"x5, the start of a header with certificates, which is long.
	if bytes.IndexByte(decoded, '.') < 0 && !bytes.HasPrefix(decoded, []byte("eyJ4N")) {
		return out, end // some other JSON, encoded twice
	}
	for _, c := range decoded[:36] { // the token's header, at least
		if !isBase64URL(c) && c != '.' {
			return out, end
		}
	}
	return append(out, Finding{Start: at, End: end}), end
}

// matchPuTTY hides the private part of a PuTTY key file. In a file it is on the
// lines after this one; in a string they follow after \n.
func matchPuTTY(line string, from, at int, out []Finding) ([]Finding, int) {
	i := skipHSpace(line, at+strings.IndexByte(line[at:], ':')+1)
	start := i
	if line[at+len("Private-")] == 'M' {
		for i < len(line) && isHex(line[i:i+1]) {
			i++
		}
		if i-start >= 40 {
			out = append(out, Finding{Start: start, End: i})
		}
		return out, i
	}
	for i < len(line) && isDigit(line[i]) {
		i++
	}
	if i == start || line[start] == '0' {
		return out, i
	}
	if isBlank(line[i:]) {
		return append(out, Finding{Start: at, End: at, opens: opensPuTTY}), len(line)
	}
	first, last := -1, -1
	for {
		j := i
		for k := countBackslashesForward(line, j); k > 0 && j+k < len(line) && (line[j+k] == 'n' || line[j+k] == 'r'); k = countBackslashesForward(line, j) {
			j += k + 1
		}
		r, end := scanBase64(line, j)
		if j == i || r.n < 4 || end < len(line) && line[end] != '\\' && line[end] != '"' && line[end] != '\'' {
			break
		}
		if first < 0 {
			first = j
		}
		i, last = end, end
	}
	if first >= 0 {
		out = append(out, Finding{Start: first, End: last})
	}
	return out, i
}
