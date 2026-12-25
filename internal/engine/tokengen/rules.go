// Package tokengen prepares metadata for the engine's built-in token patterns.
package tokengen

import (
	"cmp"
	"fmt"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
)

const MinAnchor = 3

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

// Rule is a source pattern with its derived index metadata.
type Rule struct {
	ID, Pattern                  string
	Anchors                      []string
	Min, Before                  int
	Common, Mixed, Ending, Exact bool
}

// Rules preserves detector order, including the password hash after the services.
func Rules() []Rule {
	var out []Rule
	for _, t := range append(slices.Clone(tokens), passwordHash) {
		if strings.ContainsRune(t.id, 0) {
			panic("NUL in token ID")
		}
		out = append(out, Rule{
			ID: t.id, Pattern: t.pattern, Anchors: anchorList(t.id, cmp.Or(t.anchor, t.pattern)),
			Min: shortest(parse(t.id, t.pattern)), Before: t.before,
			Common: t.common, Mixed: t.mixed, Ending: t.ending, Exact: t.exact,
		})
	}
	return out
}

func TelegramAnchors() []string { return anchorList("telegram-bot-token", ":A[A-Za-z0-9_-]") }

func anchorList(id, pattern string) []string {
	anchors := prefixes(parse(id, pattern))
	for _, a := range anchors {
		if len(a) < MinAnchor || strings.ContainsAny(a, " \x00") {
			panic(fmt.Sprintf("%s: invalid anchor %q", id, a))
		}
	}
	return anchors
}

func parse(id, pattern string) *syntax.Regexp {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		panic(id + ": " + err.Error())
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
func prefixes(pattern *syntax.Regexp) []string {
	all := extend([]prefix{{}}, pattern)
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
	short := slices.ContainsFunc(ps, func(p prefix) bool { return !p.done && len(p.s) < MinAnchor })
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
