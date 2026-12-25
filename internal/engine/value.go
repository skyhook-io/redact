package engine

import "strings"

// harmless reports whether v, the value of a name that holds a secret, is
// plainly not one: empty, a boolean, a template, a mask, an env var name,
// a file path, a cipher, or a status word.
func harmless(v string) bool {
	if v == "" || IsMarker(v) || isBlank(v) {
		return true
	}
	if harmlessWords.has(v) {
		return true
	}
	if isEncrypted(v) {
		return true
	}
	if len(v) > 3 && (v[0] == '^' || v[0] == '~') && strings.Trim(v[1:], "0123456789.") == "" && strings.Count(v, ".") == 2 {
		return true // "generate-password": "~1.7.1"
	}
	return isReference(v) || isTemplate(v) || isMask(v) || isEnvVarName(v) || isFilePath(v) || isCipher(v)
}

// isReference reports whether v says where a secret is, as 1Password, AWS and
// Vault write it.
func isReference(v string) bool {
	return strings.HasPrefix(v, "op://") || strings.HasPrefix(v, "arn:aws:") || strings.HasPrefix(v, "ssm://") || strings.HasPrefix(v, "$__") && strings.IndexByte(v, '{') > 0 && !strings.Contains(v[:len(v)-1], "}") ||
		strings.HasPrefix(v, "ref+") && strings.Contains(v, "://") || strings.HasPrefix(v, "vault:") && strings.Contains(v, "/")
}

// isEncrypted reports whether SOPS wrote v. It can be long.
func isEncrypted(v string) bool { return len(v) > 5 && strings.HasPrefix(v, "ENC[") }

// isCipher reports whether v names a way to sign, such as SHA256WithRSA, or a
// cipher with its mode, such as
// AES-256-GCM or aes/cbc/pkcs5padding.
func isCipher(v string) bool {
	if hasPrefixFold(v, "sha") && (hasSuffixFold(v, "withrsa") || hasSuffixFold(v, "withecdsa")) {
		return len(v) <= len("SHA512WithECDSA")
	}
	if len(v) > 40 {
		return false
	}
	cipher, mode := false, false
	for rest, more := v, true; more; {
		part := rest
		i := strings.IndexAny(rest, "-_/")
		if more = i >= 0; more {
			part, rest = rest[:i], rest[i+1:]
		}
		switch {
		case ciphers.has(part):
			cipher = true
		case cipherModes.has(part):
			mode = true
		case !isDigits(part):
			return false
		}
	}
	return cipher && mode
}

var ciphers = wordSet{"aes", "aes128", "aes192", "aes256", "aria", "camellia", "chacha20", "xchacha20", "salsa20", "xsalsa20", "des", "3des", "sm4", "rsa"}

var cipherModes = wordSet{"cbc", "gcm", "ctr", "ccm", "ecb", "cfb", "ofb", "xts", "siv", "ede", "ede3", "hmac", "poly1305",
	"sha", "sha1", "sha256", "sha384", "sha512", "oaep", "nopadding", "pkcs1padding", "pkcs5padding", "pkcs7padding"}

func isBlank(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isSpace(s[i]) {
			return false
		}
	}
	return true
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'
}

var harmlessWords = wordSet{
	// Booleans, nulls, and empty/sentinel literals.
	"true", "false", "yes", "no", "on", "off",
	"~", "null", "nil", "none", "undefined", "nan", "empty", "blank", "n/a", "na",
	// Status and error words.
	"expired", "invalid", "valid", "missing", "required", "optional",
	"unset", "unconfigured", "configured", "revoked", "disabled", "enabled",
	"unknown", "denied", "redacted", "rejected", "malformed", "failed", "fail",
	"incorrect", "wrong", "mismatch", "mismatched", "unauthorized", "unauthenticated",
	"forbidden", "masked", "hidden", "sanitized", "scrubbed", "omitted", "ignored",
	"skipped", "corrupt", "corrupted", "deprecated", "unsupported", "unavailable",
	"unreachable", "timeout", "refused", "accepted", "verified", "unverified",
	"rotated", "refreshed", "unchanged", "pending", "present", "absent", "set",
	"ok", "error", "err", "warn", "warning", "not_set", "not-set", "not_found", "not-found",
	// Types, in a schema or source code.
	"string", "str", "keyof", "bool", "boolean", "int", "integer", "number", "object", "bytes", "any",
	// Common prose/function words after a label (e.g. "password: must be ...").
	"must", "is", "are", "was", "were", "be", "been", "being",
	"has", "have", "had", "do", "does", "did",
	"can", "cannot", "could", "will", "would", "shall", "should", "may", "might",
	"the", "a", "an", "not", "nor", "for", "and", "or", "but", "yet",
	"to", "of", "in", "at", "by", "as", "with", "without", "from", "into",
	"if", "when", "where", "which", "that", "this", "these", "those",
	"too", "only", "also", "already", "please", "never", "always",
}

// messageWords start a message about a password when more words follow, as in
// password: reset email sent.
var messageWords = wordSet{"reset", "authentication", "authenticating", "changed", "change", "changing", "updated", "update", "updating",
	"minimum", "maximum", "mindestens", "validation", "verification", "checking", "check", "login", "policy", "length", "strength", "expires", "generated", "using",
	"field", "try", "use", "enter", "new", "old", "same", "rotation", "rotating", "unable", "could", "there", "you", "your", "it", "no", "user"}

// errorWords start an error about a password, as in
// failed to read password: connection refused.
var errorWords = wordSet{"connection", "hash", "dial", "permission", "unexpected", "signature", "cipher", "context", "operation", "upstream",
	"lookup", "exit", "access", "internal", "illegal", "server", "request", "response", "cannot", "can't", "status", "decryption",
	"encryption", "value", "resource", "network", "socket", "broken", "bad", "i/o", "rpc", "http", "tls", "x509", "json", "yaml", "crypto/bcrypt"}

// isError reports whether an error message and not a password starts at
// line[start:end], in the middle of a line.
func isError(line string, start, end int) bool {
	v, rest := strings.TrimSuffix(line[start:end], ":"), line[end:]
	if v == "EOF" || v == "file" && strings.HasPrefix(rest, " not ") {
		return true
	}
	if len(rest) < 2 || rest[0] != ' ' {
		return false
	}
	if v == "open" || v == "stat" || v == "read" || v == "write" {
		return rest[1] == '/'
	}
	return errorWords.has(v) && (isLower(rest[1]) || isDigit(rest[1]) || strings.HasPrefix(rest, " EOF"))
}

// isSize reports whether the number v is followed by "bytes" and nothing else,
// as kubectl describe shows what is in a Secret.
func isSize(v, rest string) bool {
	rest, ok := strings.CutPrefix(rest, " byte")
	return ok && (rest == "" || rest == "s") && isPlainNumber(v)
}

// genericTypes are types in source code that are followed by another one.
var genericTypes = wordSet{"optional", "option", "list", "union", "annotated", "vec"}

// isGenericType reports whether v is the start of Optional[str] or Option<String>.
func isGenericType(v string) bool {
	i := strings.IndexAny(v, "[<")
	return i > 0 && genericTypes.has(v[:i])
}

// shellDefault returns where the default in ${NAME:-default}, or in Spring's
// ${NAME:default}, is, the inner one
// of ${A:-${B:-default}}. If there is none, start is 0.
func shellDefault(v string) (start, end int) {
	for i, j := 0, len(v); j-i >= 5 && v[i] == '$' && v[i+1] == '{' && v[j-1] == '}'; i, j = start, end {
		k := i + 2
		for isWord(v[k]) || v[k] == '.' {
			k++
		}
		name := v[i+2 : k]
		if v[k] == ':' {
			k++
		}
		if name == "" || k+2 >= j {
			break
		}
		if v[k] == '-' || v[k] == '=' {
			k++
		} else if v[k-1] != ':' || !isSpringDefault(name, v[k:min(j-1, k+maxHarmlessLen)]) {
			break
		}
		start, end = k, j-1
	}
	if firstClosing(v[start:end]) < end-start {
		return 0, 0 // ${A:-b} and ${C:-d}
	}
	return start, end
}

// isSpringDefault reports whether ${name:v} gives a default, and is not a part
// of a value, as ${NAME:0:8}, or a place to read it from, as ${vault:app/db}.
func isSpringDefault(name, v string) bool {
	c, _ := classify(name)
	return (c != classNone || strings.ContainsAny(name, "._ABCDEFGHIJKLMNOPQRSTUVWXYZ")) &&
		strings.IndexByte("?+ ", v[0]) < 0 && !(isNumeric(v) && (len(v) < 6 || strings.IndexByte(v, ':') > 0)) &&
		!(strings.IndexByte(v, '/') > 0 && isStore(name)) && name != "secret"
}

// isStore reports whether name, as in ${vault:app/db}, is that of a place where
// secrets are.
func isStore(name string) bool {
	return stores.has(name[strings.LastIndexByte(name, '.')+1:])
}

var stores = wordSet{"vault", "secretsmanager", "ssm", "keyvault", "k8s"}

// firstClosing returns where the first closing brace without an opening one is
// in v, or len(v).
func firstClosing(v string) int {
	depth := 0
	for i := range len(v) {
		if v[i] == '{' {
			depth++
		} else if v[i] == '}' {
			if depth--; depth < 0 {
				return i
			}
		}
	}
	return len(v)
}

// literal returns the part of v, the value of a name that holds a secret, that
// is written out: all of it, or the default in ${NAME:-default}. It reports
// whether that is plainly no secret. Long values never are.
func literal(line string, v span) (_ span, isHarmless bool) {
	v.start, v.end = inDefault(line, v.start, v.end)
	s := line[v.start:v.end]
	return v, s == "" || len(s) <= maxHarmlessLen && harmless(s) || isEncrypted(s)
}

// inDefault narrows line[start:end] to the default if it is ${NAME:-default}.
func inDefault(line string, start, end int) (int, int) {
	if i, j := shellDefault(line[start:end]); i > 0 {
		return start + i, start + j
	}
	return start, end
}

// isTemplate reports whether v stands for a value that is filled in elsewhere.
func isTemplate(v string) bool {
	n := len(v)
	if n < 2 {
		return false
	}
	switch v[0] {
	case '$':
		if n == 2 && strings.IndexByte("123456789@*", v[1]) >= 0 {
			return true // an argument of a script
		}
		// ${...}
		if v[1] == '{' && v[n-1] == '}' && n >= 3 {
			return firstClosing(v[2:]) == n-3
		}
		// $(...)
		if v[1] == '(' && v[n-1] == ')' && n >= 3 {
			depth := 1
			for i := 2; i < n; i++ {
				if v[i] == '(' {
					depth++
				} else if v[i] == ')' {
					depth--
					if depth == 0 {
						return i == n-1
					}
				}
			}
			return false
		}
		if c, _ := classify(v[1:]); c != classNone && strings.Trim(v[1:], "_abcdefghijklmnopqrstuvwxyz") == "" {
			return true // $password
		}
		// $UPPER_CASE
		if n >= 3 && isUpper(v[1]) {
			for i := 2; i < n; i++ {
				c := v[i]
				if !isUpper(c) && !isDigit(c) && c != '_' {
					return false
				}
			}
			return true
		}
	case '{':
		// {{...}}
		if n >= 4 && v[1] == '{' && v[n-2] == '}' && v[n-1] == '}' {
			for i := 2; i+1 < n-2; i++ {
				if v[i] == '}' && v[i+1] == '}' {
					return false
				}
			}
			return true
		}
	case '%':
		// %DB_PASS%, as Windows writes it
		return isPrintfVerb(v) || n > 4 && v[n-1] == '%' && strings.Trim(v[1:n-1], "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") == ""
	case '<':
		// <password>, <YOUR_API_KEY>, <redacted>
		if n >= 3 && v[n-1] == '>' && isAlpha(v[1]) {
			var hasUpper, hasLower, hasDigit bool
			for i := 1; i < n-1; i++ {
				c := v[i]
				switch {
				case isUpper(c):
					hasUpper = true
				case isLower(c):
					hasLower = true
				case isDigit(c):
					hasDigit = true
				case c == '_' || c == '-' || c == '.' || c == ' ':
				default:
					return false
				}
			}
			return !(hasUpper && hasLower && hasDigit)
		}
	}
	return false
}

func isPrintfVerb(v string) bool {
	n := len(v)
	if n < 2 || v[0] != '%' {
		return false
	}
	i := 1
	// Python named format: %(name)s
	if v[i] == '(' {
		i++
		start := i
		for i < n && (isAlnum(v[i]) || v[i] == '_' || v[i] == '.' || v[i] == '-') {
			i++
		}
		if i == start || i >= n || v[i] != ')' {
			return false
		}
		i++
	} else {
		for i < n && (v[i] == '+' || v[i] == '-' || v[i] == '#' || v[i] == ' ' || v[i] == '0') {
			i++
		}
		if i < n && v[i] == '[' {
			i++
			start := i
			for i < n && isDigit(v[i]) {
				i++
			}
			if i == start || i >= n || v[i] != ']' {
				return false
			}
			i++
		}
		for i < n && isDigit(v[i]) {
			i++
		}
		if i < n && v[i] == '.' {
			i++
			for i < n && isDigit(v[i]) {
				i++
			}
		}
	}
	if i != n-1 {
		return false
	}
	switch v[i] {
	case 's', 'v', 'q', 'd', 'x', 'X', 'w', 't', 'f', 'F', 'g', 'G', 'e', 'E', 'o', 'O', 'b', 'p', 'T', 'c', 'u', 'i':
		return true
	}
	return false
}

// isMask reports whether v consists solely of masking characters (*, x, X, ., •).
// Pure x/X masks require at least three characters so a single "x" still counts
// as a value.
func isMask(v string) bool {
	if len(v) == 0 {
		return false
	}
	if i := strings.IndexByte("[<(", v[0]); i >= 0 && v[len(v)-1] == "]>)"[i] && maskWords.has(v[1:len(v)-1]) {
		return true // [omitted]
	}
	if isRedactedNote(v) {
		return true
	}
	onlyX := true
	for i := 0; i < len(v); {
		switch v[i] {
		case 'x', 'X':
			i++
		case '*', '.':
			onlyX = false
			i++
		case 0xe2:
			if i+2 < len(v) && v[i+1] == 0x80 && v[i+2] == 0xa2 {
				onlyX = false
				i += 3
				continue
			}
			return false
		default:
			return false
		}
	}
	if onlyX {
		return len(v) >= 3
	}
	return true
}

// isRedactedNote reports whether v is the word redacted, with or without a word
// on what was hidden: <redacted:unchanged>, REDACTED-changed. The bracket at the
// end can be missing, as a value can end before it.
func isRedactedNote(v string) bool {
	v = strings.TrimRight(strings.TrimLeft(v, "[<("), "]>)")
	const word = "redacted"
	if len(v) < len(word) || !strings.EqualFold(v[:len(word)], word) {
		return false
	}
	rest := strings.TrimLeft(v[len(word):], "]>)") // [REDACTED]:NoSchedule, a taint
	if rest == "" {
		return true
	}
	if strings.IndexByte(":-_", rest[0]) < 0 || len(rest) > 24 {
		return false
	}
	for i := 1; i < len(rest); i++ {
		if c := rest[i] | 0x20; c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

// maskWords stand in brackets for a secret that another program has hidden.
var maskWords = wordSet{"redacted", "omitted", "hidden", "masked", "filtered", "sanitized", "scrubbed", "removed", "secret", "withheld"}

// isEnvVarName reports whether v looks like an UPPER_CASE environment variable
// name containing at least one underscore. One with digits must also have a
// word for a secret in it, as DB_PASSWORD_2.
func isEnvVarName(v string) bool {
	n := len(v)
	if n < 3 || !isUpper(v[0]) || v[n-1] == '_' {
		return false
	}
	hasUnderscore := false
	letters, digits := 0, 0
	for i := 0; i < n; i++ {
		c := v[i]
		switch {
		case isUpper(c):
			letters++
		case isDigit(c):
			digits++
		case c == '_':
			if i > 0 && v[i-1] == '_' {
				return false
			}
			hasUnderscore = true
		default:
			return false
		}
	}
	if !hasUnderscore || letters < 2 {
		return false
	}
	if digits == 0 {
		return true
	}
	var buf [maxWords]string
	for _, w := range splitWords(v, &buf) {
		if isHead(strings.TrimRight(w, "0123456789")) {
			return true
		}
	}
	return false
}

var pathExtensions = []string{".key", ".pem", ".crt", ".json", ".yaml", ".yml", ".txt", ".env", ".p12", ".jks"}

func isFilePath(v string) bool {
	n := len(v)
	if n < 2 {
		return false
	}

	rooted := false
	drive := false
	start := 0
	switch {
	case v[0] == '/':
		if v[1] == '/' {
			return false
		}
		rooted = true
		start = 1
	case strings.HasPrefix(v, "./"):
		rooted = true
		start = 2
	case strings.HasPrefix(v, "../"):
		rooted = true
		start = 3
	case strings.HasPrefix(v, "~/"):
		rooted = true
		start = 2
	case n >= 3 && isAlpha(v[0]) && v[1] == ':' && (v[2] == '\\' || v[2] == '/'):
		rooted = true
		drive = true
		start = 3
		if v[2] == '\\' && n >= 4 && v[3] == '\\' {
			start = 4
		}
	}

	if rooted {
		return isRootedPath(v, start, drive)
	}
	return isRelativePathWithExt(v)
}

func isRootedPath(v string, start int, drive bool) bool {
	n := len(v)
	if start >= n {
		return false
	}
	seps := 1
	lastSep := start - 1
	var hasUpper, hasLower, hasDotUnderDash bool
	for i := start; i < n; i++ {
		c := v[i]
		switch {
		case c == '/':
			if i == lastSep+1 {
				return false
			}
			seps++
			lastSep = i
		case c == '\\':
			if !drive {
				return false
			}
			// Allow escaped backslashes (\\) in JSON-encoded Windows paths.
			if i+1 < n && v[i+1] == '\\' {
				i++
			}
			seps++
			lastSep = i
		case isUpper(c):
			hasUpper = true
		case isLower(c):
			hasLower = true
		case isDigit(c):
		case c == '.' || c == '_' || c == '-':
			hasDotUnderDash = true
		case c == '~' || c == '@':
		default:
			return false
		}
	}
	// A base64 secret starting with '/' mixes cases and has no '.', '_' or '-'.
	if v[0] == '/' && hasUpper && hasLower && !hasDotUnderDash {
		return false
	}
	if seps >= 2 {
		return true
	}
	return hasFileExtension(v[lastSep+1:])
}

func isRelativePathWithExt(v string) bool {
	hasExt := false
	for _, ext := range pathExtensions {
		if hasSuffixFold(v, ext) {
			hasExt = true
			break
		}
	}
	if !hasExt {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != '-' && c != '/' && c != '\\' {
			return false
		}
	}
	return true
}

func hasFileExtension(base string) bool {
	for _, ext := range pathExtensions {
		if hasSuffixFold(base, ext) {
			return true
		}
	}
	dot := strings.LastIndexByte(base, '.')
	if dot <= 0 || dot == len(base)-1 {
		return false
	}
	ext := base[dot+1:]
	if len(ext) > 10 {
		return false
	}
	hasLetter := false
	for i := 0; i < len(ext); i++ {
		c := ext[i]
		if isAlpha(c) {
			hasLetter = true
		} else if !isDigit(c) {
			return false
		}
	}
	return hasLetter
}

func isAlpha(c byte) bool { return isLower(c) || isUpper(c) }
