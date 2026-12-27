package engine

import (
	"slices"
	"strings"
)

// class says what a name, such as DB_PASSWORD or tokenSecretRef, tells about
// the value beside it. It is not a decision: each caller applies its own
// policy, as a bare "secret" holds a credential in an environment variable
// and names a Kubernetes Secret in most configuration.
type class uint8

const (
	classNone       class = iota // says nothing: MAX_TOKENS, publicKey, replicas
	classReference               // says where a secret is: secretName, tokenSecretRef, PASSWORD_FILE
	classCode                    // a one-time code: otp, verification_code
	classDeviceCode              // OAuth device_code or a hardware model
	classVerifier                // PKCE code_verifier
	classAbbrev                  // abbreviated secret or token, only with a generated value
	classWeak                    // may hold a secret: a bare key, pass, auth or credentials
	classPass                    // a bare pass or pwd: a password, a test that passed, a directory
	classSecret                  // a bare secret, which is often the name of a Kubernetes Secret
	classToken                   // a bare token
	classStrong                  // holds a secret: password, clientSecret, API_KEY
)

// maybe reports whether the value may be a secret: enough for an environment
// variable or a name/value pair.
func (c class) maybe() bool { return c >= classCode }

// likely reports whether the value is a secret unless it plainly says
// otherwise: enough for a field, an assignment or a flag.
func (c class) likely() bool { return c >= classToken }

// nameAnchors are the literals, in lower case, one of which every name that
// classify calls weak or strong contains. TestNameAnchors checks that.
var nameAnchors = []string{"pass", "pwd", "pw=", "pw:", "pw ", `pw"`, "secret", "token", "key", "auth", "bearer", "sec=", "cred", "phrase", "_pw", "-pw", "psw", "psk", "rootpw", "bindpw", "_pat", "-pat", "bw_session", "otp", "sonar.login", "sonar_login",
	// Avoid bare "sec", which consumes "Security" before the scanner reads
	// "Security token". Match the separator or end of the preceding word.
	"_sec", "-sec", ".sec", "tsec", "ppsec",
	"_tok", "-tok", ".tok", "sstok", "pitok", "shtok", // auth and bearer are covered above
	"e_verifier", "e-verifier", "e.verifier", "deverifier",
	"t_assertion", "t-assertion", "t.assertion", "tassertion",
	"ce_code", "ce-code", "ce.code", "cecode",
}

// codeAnchors are the same for names of one-time codes. They are a detector of
// their own because all anchors of one are looked up at the same place in them,
// and these are found faster at another.
var codeAnchors = []string{"tion_code", "tion-code", "tion.code", "tioncode", "fa_code", "fa-code", "fa.code", "facode", "sms_code", "sms-code", "smscode", "time_code", "time-code", "timecode", "reset_code", "reset-code", "resetcode"}

// maxNameLen is the longest name classify looks at.
const maxNameLen = 256

// classify reads the words of name, in camelCase, snake_case, kebab-case or
// dotted form. plural reports a plural name (passwords, API_KEYS), which above
// a map covers the values below it, and beside a plain number counts something.
func classify(name string) (c class, plural bool) {
	if len(name) == 0 || len(name) > maxNameLen {
		return classNone, false
	}
	var buf [maxWords]string
	w := splitWords(name, &buf)

	// PASSWORD_2, SECRET_KEY_BASE and API_KEY_PROD are named by what is before.
	for len(w) > 0 {
		last := w[len(w)-1]
		if trimmed := strings.TrimRight(last, "0123456789"); trimmed != last && (trimmed == "" || isHead(trimmed)) {
			if trimmed == "" {
				w = w[:len(w)-1]
			} else {
				w[len(w)-1] = trimmed
			}
			continue
		}
		if len(w) > 1 && trailingWords.has(last) {
			w = w[:len(w)-1]
			continue
		}
		break
	}
	if len(w) == 0 || eqFold(w[len(w)-1], "key") && hasSuffixFold(name, "keyhash") { // of a certificate's public key
		return classNone, false
	}
	last, before := w[len(w)-1], w[:len(w)-1]
	if name == "SSHPASS" || eqFold(name, "bw_session") { // of Bitwarden
		return classStrong, false
	}
	if hasSuffixFold(name, "sonar.login") || hasSuffixFold(name, "sonar_login") { // a token, or the name of a user
		return classSecret, false
	}
	if name == "Sid" { // the name of a statement in an AWS policy
		return classNone, false
	}
	if eqFold(last, "session") || eqFold(last, "sessionid") || eqFold(last, "sessid") || eqFold(last, "sid") && len(before) == 0 ||
		eqFold(last, "id") && len(before) > 0 && eqFold(before[len(before)-1], "session") || len(last) > len("cookie") && hasSuffixFold(strings.TrimRight(last, "0123456789"), "cookie") {
		return classWeak, false
	}
	if referenceWords.has(last) || len(w) > 2 && eqFold(w[0], "existing") && eqFold(w[1], "secret") { // existingSecretPasswordKey, in a Helm chart
		return classReference, false
	}
	prev := ""
	if len(before) > 0 {
		prev = before[len(before)-1]
	}

	if n := len(last); n >= 4 && (last[n-1] == 's' || last[n-1] == 'S') && (last[n-2] != 's' && last[n-2] != 'S') {
		last, plural = last[:n-1], true
	}
	switch {
	case hasSuffixFold(last, "password"), hasSuffixFold(last, "passwd"), hasSuffixFold(last, "passphrase"), hasSuffixFold(last, "passcode"),
		hasSuffixFold(last, "passwort"), hasSuffixFold(last, "passord"), hasSuffixFold(last, "seedphrase"):
		// allowEmptyPassword and hasPassword are settings.
		for _, b := range before {
			if settingWords.has(b) {
				return classNone, false
			}
		}
		if settingWords.has(last) {
			return classNone, false
		}
		return classStrong, plural
	case compoundSecrets.has(last), eqFold(last, "phrase") && phraseWords.has(prev), hasSuffixFold(name, "_pw"), hasSuffixFold(name, "-pw"):
		return classStrong, plural
	case eqFold(last, "pass"), eqFold(last, "pwd"):
		if passWords.has(prev) {
			return classNone, false
		}
		if prev != "" && !countWords.has(prev) && !settingWords.has(prev) {
			return classStrong, plural
		}
		return classPass, plural
	case hasPrefixFold(name, "checksum/"): // of a Secret, in a Helm chart
		return classNone, false
	case eqFold(last, "secret"):
		if prev == "" && !hasSuffixFold(name, "string") {
			return classSecret, plural
		}
		if referenceSecrets.has(prev) {
			return classReference, false
		}
		if settingWords.has(prev) {
			return classNone, false
		}
		if strongSecrets.has(prev) && !strings.HasSuffix(name, "auth-secret") { // that is an Ingress annotation
			return classStrong, plural
		}
		if hasSuffixFold(name, "secret_string") || hasSuffixFold(name, "secretstring") {
			return classStrong, plural // of AWS Secrets Manager
		}
		return classSecret, plural
	case eqFold(last, "token"):
		if prev == "" {
			return classToken, plural
		}
		if publicWords.has(prev) {
			return classNone, false
		}
		strong := strongTokens.has(prev)
		for _, b := range before {
			if countWords.has(b) && (!strong || plural) || settingWords.has(b) {
				return classNone, false // and not INPUT_API_TOKEN
			}
		}
		if strong || hasPrefixFold(name, "x-") { // a header
			return classStrong, plural
		}
		return classToken, plural
	case eqFold(last, "key"):
		if prev == "" {
			return classWeak, plural
		}
		if plainKeys.has(prev) || settingWords.has(prev) || slices.ContainsFunc(before, publicWords.has) && !slices.ContainsFunc(before, privateWords.has) {
			return classNone, false
		}
		if plural && eqFold(prev, "shared") { // the columns that two tables have
			return classNone, false
		}
		if strongKeys.has(prev) || hasPrefixFold(name, "x-functions-") { // of Azure
			return classStrong, plural
		}
		return classWeak, plural
	case eqFold(last, "pat") && prev != "", eqFold(last, "skey"): // GITHUB_PAT; Duo's secret key
		return classWeak, plural
	case eqFold(last, "otp"), eqFold(last, "totp"), eqFold(last, "code") && (codeWords.has(prev) || len(before) > 1 && eqFold(prev, "time") && eqFold(before[len(before)-2], "one")):
		return classCode, plural
	case eqFold(last, "bearer"), eqFold(last, "auth"), eqFold(last, "credential"), eqFold(last, "cred"):
		if settingWords.has(prev) {
			return classNone, false
		}
		if eqFold(prev, "rediscli") {
			return classStrong, plural
		}
		return classWeak, plural
	case eqFold(last, "verifier") && eqFold(prev, "code"):
		return classVerifier, plural
	case eqFold(last, "assertion") && eqFold(prev, "client"):
		return classStrong, plural
	case eqFold(last, "code") && eqFold(prev, "device"):
		return classDeviceCode, plural
	case eqFold(last, "sec") && (eqFold(prev, "client") || eqFold(prev, "app")),
		eqFold(last, "tok") && abbreviatedTokens.has(prev):
		return classAbbrev, plural
	}
	return classNone, false
}

// isHead reports whether w alone can name a secret, so that its digits are a
// counter (password2) and not part of the word (oauth2, s3).
func isHead(w string) bool {
	return hasSuffixFold(w, "password") || hasSuffixFold(w, "passwd") || hasSuffixFold(w, "passphrase") ||
		compoundSecrets.has(w) || eqFold(w, "pass") || eqFold(w, "pwd") || eqFold(w, "secret") ||
		eqFold(w, "token") || eqFold(w, "key")
}

// wordSet is a small set of lower-case words.
type wordSet []string

func (s wordSet) has(w string) bool {
	for _, x := range s {
		if len(x) == len(w) && eqFold(w, x) {
			return true
		}
	}
	return false
}

var (
	// referenceWords end a name that says where a secret is.
	referenceWords = wordSet{"name", "names", "ref", "refs", "reference", "path", "paths", "file", "files", "filename",
		"dir", "id", "ids", "uri", "url", "arn", "selector", "mount", "volume", "version", "field", "var", "env"}
	// trailingWords say which or in what form, after the word that matters.
	trailingWords = wordSet{"base", "base64", "b64", "encoded", "hash", "hashed", "plain", "plaintext", "raw", "value", "values",
		"data", "string", "text", "prod", "production", "bedrock", "dev", "staging", "stage", "test", "live", "sandbox",
		"old", "new", "current", "previous", "primary", "secondary", "default", "private"}
	// settingWords make a name a setting about a secret.
	settingWords = wordSet{"allow", "allowed", "has", "is", "no", "with", "without", "require", "requires", "required",
		"enable", "enabled", "disable", "disabled", "use", "uses", "skip", "show", "empty", "validate", "nopassword", "nopasswd", "automount", "missing", "invalid"}
	// phraseWords make a phrase the key of a wallet.
	phraseWords = wordSet{"seed", "recovery", "secret", "mnemonic"}
	// codeWords make a code one that is sent to a person to log in with.
	codeWords = wordSet{"otp", "totp", "mfa", "2fa", "fa", "sms", "verification", "confirmation", "onetime", "reset"}
	// passWords make a pass a step of a program, or a pwd a directory.
	passWords = wordSet{"render", "shader", "compiler", "optimizer", "analysis", "forward", "backward", "cur", "work"}
	// countWords make tokens and passes things that are counted or walked.
	countWords = wordSet{"max", "min", "num", "number", "total", "count", "page", "next", "continue", "continuation", "cancel", "cancellation",
		"eos", "bos", "pad", "unk", "stop", "start", "special", "input", "output", "prompt", "completion", "cached", "reasoning", "usage", "first", "last", "per", "remaining", "limit"}
	referenceSecrets = wordSet{"existing", "pull", "tls", "image", "from", "target", "source", "cert", "certificate"}
	strongSecrets    = wordSet{"client", "app", "shared", "consumer", "webhook", "signing", "jwt", "hmac", "api", "cookie",
		"session", "oauth", "oauth2", "oidc", "token", "access", "auth", "hook", "bot", "master", "encryption", "admin"}
	abbreviatedTokens = wordSet{"access", "api", "auth", "bearer", "refresh"}
	strongTokens      = wordSet{"access", "api", "auth", "bearer", "refresh", "session", "id", "csrf", "xsrf", "security", "secret",
		"bot", "app", "user", "admin", "personal", "deploy", "registry", "github", "gitlab", "slack", "vault", "npm", "oauth",
		"oauth2", "service", "webhook", "registration", "join", "bootstrap", "login", "identity", "private"}
	strongKeys = wordSet{"api", "private", "secret", "access", "encryption", "signing", "license", "master", "account",
		"subscription", "auth", "hmac", "jwt", "aes", "rsa", "ssh", "session", "admin", "app", "application", "decryption", "unseal", "write", "ingest", "ingestion", "integration",
		"sdk", "service", "server", "shared", "preshared", "role", "storage", "setup"}
	// publicWords are in names of keys that everyone may read, such as
	// NEXT_PUBLIC_API_KEY.
	publicWords = wordSet{"public", "publishable"}
	// privateWords are in names of keys that are secret though what they are
	// for is public, such as PUBLIC_BUCKET_SIGNING_KEY.
	privateWords = wordSet{"secret", "private", "signing", "encryption", "master"}
	// plainKeys are keys of a map, a table or a public key pair.
	plainKeys = wordSet{"cache", "partition", "sort", "object", "foreign", "row", "routing", "idempotency", "s3",
		"bucket", "lookup", "dedup", "host", "known", "map", "group", "label", "annotation", "topology", "index", "unique",
		"message", "config", "data", "metric", "tag", "lock", "queue", "file", "hot", "json", "registry", "node", "resource"}
	// compoundSecrets are names written as one word.
	compoundSecrets = wordSet{"jwtsecret", "apikey", "apitoken", "apisecret", "authtoken", "authkey", "accesstoken", "accesskey",
		"secretkey", "secretaccesskey", "sharedaccesskey", "accountkey", "privatekey", "clientsecret", "appsecret",
		"sessiontoken", "bearertoken", "refreshtoken", "idtoken", "signingkey", "signingsecret", "encryptionkey", "masterkey",
		"webhooksecret", "secrettoken", "usertoken", "bottoken", "csrftoken", "xsrftoken", "zapikey",
		"requirepass", "masterauth", "psw", "psk", "rootpw", "bindpw"}
)

const maxWords = 12

// splitWords returns the last maxWords words of name, in order, as parts of
// name.
func splitWords(name string, buf *[maxWords]string) []string {
	n := maxWords
	end := len(name)
	for end > 0 && n > 0 {
		for end > 0 && !isAlnum(name[end-1]) {
			end--
		}
		if end == 0 {
			break
		}
		start := end - 1
		for start > 0 && isAlnum(name[start-1]) && !wordBreak(name, start, end) {
			start--
		}
		n--
		buf[n] = name[start:end]
		end = start
	}
	return buf[n:]
}

// wordBreak reports whether a word starts at i in camelCase: dbPassword before
// P, APIKey before K.
func wordBreak(s string, i, end int) bool {
	if !isUpper(s[i]) {
		return false
	}
	return !isUpper(s[i-1]) || i+1 < end && isLower(s[i+1])
}

func isUpper(c byte) bool { return 'A' <= c && c <= 'Z' }
func isLower(c byte) bool { return 'a' <= c && c <= 'z' }
func isDigit(c byte) bool { return '0' <= c && c <= '9' }
func isAlnum(c byte) bool { return isLower(c) || isUpper(c) || isDigit(c) }

func lowerASCII(c byte) byte {
	if isUpper(c) {
		return c + 'a' - 'A'
	}
	return c
}

// eqFold reports whether w is lower, a lower-case ASCII string, in any case.
func eqFold(w, lower string) bool {
	if len(w) != len(lower) {
		return false
	}
	for i := 0; i < len(w); i++ {
		if lowerASCII(w[i]) != lower[i] {
			return false
		}
	}
	return true
}

func hasSuffixFold(w, lower string) bool {
	return len(w) >= len(lower) && eqFold(w[len(w)-len(lower):], lower)
}
