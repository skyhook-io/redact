package engine

import (
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:generate go run generate.go

// Keep the three strings in one record to avoid per-rule string headers.
// Only the ID and anchors need to be NUL-free. The pattern is kept verbatim.
type tokenSpec struct {
	text                         string
	min, before                  uint16
	common, mixed, ending, exact bool
}

type token struct {
	id, pattern                  string
	anchors                      []string
	min, before                  int
	common, mixed, ending, exact bool
	once                         sync.Once
	re                           *regexp.Regexp
}

func tokenRules() []token {
	rules := make([]token, len(tokenData))
	for i, spec := range tokenData {
		id, rest, _ := strings.Cut(spec.text, "\x00")
		anchors, pattern, _ := strings.Cut(rest, "\x00")
		rules[i] = token{id: id, pattern: pattern, anchors: strings.Split(anchors, " "),
			min: int(spec.min), before: int(spec.before),
			common: spec.common, mixed: spec.mixed, ending: spec.ending, exact: spec.exact}
	}
	return rules
}

func tokenDetectors() []detector {
	ds := []detector{githubAppTokenDetector(), jwtDetector(), telegramDetector(), tokenFragmentDetector()}
	rules := tokenRules()
	for i := range rules {
		t := &rules[i]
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
	// AWS publishes this exact ID in its examples. A credential field or
	// explicit rule can still hide it independently.
	if t.id == "aws-access-key-id" && line[start:end] == "AKIAIOSFODNN7EXAMPLE" &&
		(start == 0 || !isWord(line[start-1]) && line[start-1] != '-') &&
		(end == len(line) || !isWord(line[end]) && line[end] != '-') {
		return out, end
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

// githubAppTokenDetector matches the newer GitHub App token form
// ghs_<app id>_<JWT>, or without the id.
func githubAppTokenDetector() detector {
	return detector{
		id:      "github-app-token",
		anchors: []string{"ghs_", "ghu_"},
		match:   matchGitHubAppToken,
	}
}

func matchGitHubAppToken(line string, from, at int, out []Finding) ([]Finding, int) {
	if !startsAt(line, at) {
		return out, at + 1
	}
	j := at + len("ghs_")
	for j < len(line) && isDigit(line[j]) {
		j++
	}
	if j > at+len("ghs_") && j < len(line) && line[j] == '_' {
		j++
	}
	// Resume at j (not j+1) when no JWT starts here so a nested ghs_ at j is not skipped.
	if !startsJSON(line[j:]) {
		return out, j
	}
	end, ok := jwtEnd(line, j)
	if !ok {
		for j < len(line) && isBase64URL(line[j]) { // as in matchJWT
			j++
		}
		return out, j
	}
	return append(out, Finding{Start: at, End: end}), end
}

// telegramDetector finds the tokens of Telegram bots: 123456789:A and 34 more.
// https://core.telegram.org/bots/api#authorizing-your-bot
func telegramDetector() detector {
	return detector{
		id:      "telegram-bot-token",
		anchors: strings.Split(telegramPrefixes, " "),
		match: func(line string, from, at int, out []Finding) ([]Finding, int) {
			start, end := at, at+1
			for start > from && isDigit(line[start-1]) {
				start--
			}
			for end < len(line) && isBase64URL(line[end]) {
				end++
			}
			body := line[at+1 : end]
			if at-start < 5 || at-start > 12 || !startsAt(line, start) && !strings.HasSuffix(line[:start], "bot") || len(body) < 34 || len(body) > 45 || isName(body) || !contentOf(body).digit && !isMixedCase(body) {
				return out, at + 1
			}
			return append(out, Finding{Start: start, End: end}), end
		},
	}
}
