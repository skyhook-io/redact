package engine

import (
	"cmp"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// token is a kind of secret with a known format.
type token struct {
	id string
	// pattern matches the whole token. Its anchors are worked out from it, so
	// its first three bytes must be literal or one of a few, as in gh[ps]_.
	pattern string
	// anchor is for a token whose first bytes tell nothing: what it has after
	// exactly before bytes, as a pattern.
	anchor string
	before int
	// common says that ordinary text may look like this. The match must then
	// be a whole word, with a letter and a digit after the anchor, or a random
	// mix of letters. Without it a match is hidden wherever it is, to the end
	// of the word: two tokens in a row, or a token with something stuck to it,
	// are still secret.
	common bool
	// mixed is common for tokens that are a mix of small letters, capitals and
	// digits, unlike the names of hosts and pods, which have no capitals.
	mixed bool
	// ending says that words end like the anchor, as in task-… and MYAPI-…, so
	// that the token must start a word.
	ending bool
	// exact says that nothing else has this shape, not even words joined by -.
	exact bool

	anchors []string
	min     int // the shortest match
	once    sync.Once
	re      *regexp.Regexp
}

// tokens is every known format, from the tokens_*.go files.
var tokens = slices.Concat(aiTokens, cloudTokens, codeTokens, serviceTokens)

// Password hashes can be cracked offline: https://manpages.debian.org/testing/libcrypt-dev/crypt.5.en.html
// and https://github.com/P-H-C/phc-winner-argon2
var passwordHash = &token{id: "password-hash", exact: true, pattern: `\$(?:apr1|1)\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}|` +
	`\$2[abxy]\$[0-9]{2}\$[./A-Za-z0-9]{53}|` +
	`\$5\$(?:rounds=[0-9]{1,9}\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}|` +
	`\$6\$(?:rounds=[0-9]{1,9}\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}|` +
	`\$y\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{1,86}\$[./A-Za-z0-9]{43}|` +
	`\$argon2(?:id|i|d)\$v=[0-9]{1,3}\$m=[0-9]{1,10},t=[0-9]{1,10},p=[0-9]{1,5}\$[A-Za-z0-9+/]{11,}\$[A-Za-z0-9+/]{16,}`}

func tokenDetectors() []detector {
	ds := []detector{githubAppTokenDetector(), jwtDetector(), telegramDetector()}
	for _, t := range append(slices.Clone(tokens), passwordHash) {
		t.anchors = prefixes(cmp.Or(t.anchor, t.pattern))
		t.min = shortest(parse(t.pattern))
		ds = append(ds, detector{id: t.id, anchors: t.anchors, match: t.match})
	}
	return ds
}

// tokenWindow is how much is matched with the pattern, as a regular expression
// may read all it is given even when it is not going to match. What fills the
// window goes on to the end of the characters that tokens are made of.
const tokenWindow = 512

func (t *token) match(line string, from, at int, out []Finding) ([]Finding, int) {
	start := at - t.before
	common := t.common || t.mixed
	if start < from || len(line)-start < t.min || (common || t.ending && line[max(0, start-1)] != '_') && !startsAt(line, start) {
		return out, at + 1
	}
	// Most look-alikes are too short, which is quicker to see without the pattern.
	for i := start; i < start+t.min; i++ {
		if line[i] <= ' ' || line[i] == '"' {
			return out, at + 1
		}
	}
	end := start + t.length(line[start:], tokenWindow)
	if end == start || common && end < len(line) && (isWord(line[end]) || line[end] == '(') ||
		common && strings.HasSuffix(line[:start], "://") {
		return out, max(at+1, end-tokenWindow)
	}
	body := line[start:end]
	for _, a := range t.anchors {
		if strings.HasPrefix(line[at:], a) && at+len(a) < end {
			body = line[at+len(a) : end]
		} else if strings.HasPrefix(line[at:], a) {
			body = strings.TrimRight(line[start:at], "_-.")
		}
	}
	last := body[strings.LastIndexAny(body, "-_.")+1:] // of proj-xxxxxxxx
	if isMask(body) || !t.exact && isName(body) || len(last) >= 16 && isMask(last) {
		return out, end
	}
	if t.before > 0 {
		body = line[start:end]
	}
	c := contentOf(body)
	if common && !(c.digit && (c.lower || c.upper)) && !(len(body) >= 30 && isMixedCase(body)) || t.mixed && !(c.lower && c.upper) {
		return out, end
	}
	if end < len(line) && isAlnum(line[end]) {
		for end < len(line) && isWord(line[end]) {
			end++
		}
	}
	if (common || t.ending || !startsAt(line, start)) && isFileExt(line[end:]) {
		return out, end
	}
	// The last bytes may be the first of another token, as in hf_…hf_….
	return append(out, Finding{Start: start, End: end}), max(at+1, end-maxPrefix)
}

// isFileExt reports whether s starts with the end of the name of a file, as in
// app_e3b0c442….js. Such a name often has a hash in it.
func isFileExt(s string) bool {
	if len(s) < 3 || s[0] != '.' {
		return false
	}
	i := 1
	for i < len(s) && isWord(s[i]) {
		i++
	}
	return slices.Contains(fileExts, s[1:i])
}

var fileExts = []string{"js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "woff", "woff2", "json", "html", "log", "gz", "min"}

// length returns the length of the token that s starts with, or 0.
func (t *token) length(s string, window int) int {
	t.once.Do(func() { t.re = regexp.MustCompile("^(?:" + t.pattern + ")") })
	loc := t.re.FindStringIndex(s[:min(len(s), window)])
	if loc == nil {
		return 0
	}
	end := loc[1]
	if end >= window-1 && end < len(s) { // the last byte may be one that a token cannot end with
		for end < len(s) && (isWord(s[end]) || strings.IndexByte("-+/=.", s[end]) >= 0) {
			end++
		}
	}
	return end
}

// isMixedCase reports whether s has capitals all over it, and not just at the
// start of each word as in camelCase.
func isMixedCase(s string) bool {
	capitals := 0
	for i := 0; i < len(s); i++ {
		if isUpper(s[i]) {
			capitals++
		}
	}
	return capitals > len(s)/4 && capitals < len(s)*3/4
}

type content struct{ lower, upper, digit bool }

func contentOf(s string) (c content) {
	for i := 0; i < len(s); i++ {
		c.lower = c.lower || isLower(s[i])
		c.upper = c.upper || isUpper(s[i])
		c.digit = c.digit || isDigit(s[i])
	}
	return c
}

// isName reports whether s is like runner-manager-7f9b8c or your_key_goes_here:
// lower-case words, and maybe some short ids, joined by - or _.
func isName(s string) bool {
	if isUUID(s[max(0, len(s)-36):]) {
		return false
	}
	parts, words := 0, 0
	for len(s) > 0 {
		n := strings.IndexAny(s, "-_")
		if n < 0 {
			n = len(s)
		}
		c := contentOf(s[:n])
		if c.upper || n >= 16 {
			return false
		}
		parts++
		if c.lower && !c.digit && n > 1 {
			words++
		}
		s = s[min(n+1, len(s)):]
	}
	return parts > 1 && 2*words >= parts
}

func parse(pattern string) *syntax.Regexp {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		panic("redact: " + err.Error())
	}
	return re
}

// shortest returns the length of the shortest match of re.
func shortest(re *syntax.Regexp) int {
	n := 0
	switch re.Op {
	case syntax.OpLiteral:
		return len(string(re.Rune))
	case syntax.OpCharClass:
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		return shortest(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min * shortest(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			n += shortest(sub)
		}
	case syntax.OpAlternate:
		n = shortest(re.Sub[0])
		for _, sub := range re.Sub[1:] {
			n = min(n, shortest(sub))
		}
	}
	return n
}

// maxPrefixes is how many anchors one pattern may lead to.
const maxPrefixes = 128

// prefixes returns the literals one of which starts every match of pattern.
func prefixes(pattern string) []string {
	all := extend([]prefix{{}}, parse(pattern))
	var out []string
	for _, p := range all {
		out = append(out, p.s)
	}
	slices.Sort(out)
	// With sk-, sk-proj- is not needed.
	kept := out[:1]
	for _, s := range out[1:] {
		if !strings.HasPrefix(s, kept[len(kept)-1]) {
			kept = append(kept, s)
		}
	}
	return kept
}

// prefix is the start of a match, or all of one that can still go on.
type prefix struct {
	s    string
	done bool
}

// extend adds what re matches to every prefix that is not done.
func extend(ps []prefix, re *syntax.Regexp) []prefix {
	var out []prefix
	add := func(next ...string) {
		for _, p := range ps {
			if p.done {
				out = append(out, p)
				continue
			}
			for _, s := range next {
				out = append(out, prefix{p.s + s, false})
			}
		}
	}
	short := slices.ContainsFunc(ps, func(p prefix) bool { return !p.done && len(p.s) < minAnchor })
	switch re.Op {
	case syntax.OpLiteral:
		add(string(re.Rune))
		return out
	case syntax.OpCharClass:
		var class []string
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= min(re.Rune[i+1], unicode.MaxASCII); r++ {
				class = append(class, string(r))
			}
		}
		if len(class) <= 8 || short && len(class)*len(ps) <= maxPrefixes {
			add(class...)
			return out
		}
	case syntax.OpRepeat:
		if short && re.Min > 0 {
			ps = extend(ps, re.Sub[0])
		}
	case syntax.OpCapture:
		return extend(ps, re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			ps = extend(ps, sub)
		}
		return ps
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			out = append(out, extend(ps, sub)...)
		}
		return out
	case syntax.OpQuest:
		return append(extend(ps, re.Sub[0]), ps...)
	}
	for _, p := range ps {
		out = append(out, prefix{p.s, true})
	}
	return out
}
