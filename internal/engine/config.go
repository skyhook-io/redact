package engine

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Config contains additions to the built-in rules.
type Config struct {
	Fields   []string          `json:"fields,omitempty"`
	Patterns map[string]string `json:"patterns,omitempty"`
}

// Rules is immutable. The zero value uses the built-in index.
type Rules struct{ idx *index }

func (r Rules) index() *index {
	if r.idx == nil {
		return std()
	}
	return r.idx
}

const maxRules = 50

// Compile validates all rules up front. The command wrapper needs validation
// alone: only its filter subprocesses will use the index.
func Compile(c Config, validateOnly bool) (Rules, error) {
	count := len(c.Fields) + len(c.Patterns)
	if count == 0 {
		return Rules{}, nil
	}
	if count > maxRules || count+len(builtins()) > maxDetectors {
		return Rules{}, fmt.Errorf("at most %d custom rules", maxRules)
	}
	var r Rules
	var fields map[string]struct{}
	var ds []detector
	if len(c.Fields) > 0 {
		fields = make(map[string]struct{}, len(c.Fields))
	}
	for i, s := range c.Fields {
		if !validName(s, minAnchor, maxNameLen) || strings.HasSuffix(s, ".") {
			return Rules{}, fmt.Errorf("fields[%d]: use 3 to %d ASCII letters, digits, dots, underscores or hyphens, including a letter or digit and no trailing dot", i, maxNameLen)
		}
		key := strings.ToLower(s)
		if _, ok := fields[key]; ok {
			return Rules{}, fmt.Errorf("fields[%d]: duplicate field (case insensitive)", i)
		}
		fields[key] = struct{}{}
		ds = append(ds, detector{id: customField, anchors: []string{key}, fold: true, match: fieldMatcher(len(key))})
	}
	for _, id := range slices.Sorted(maps.Keys(c.Patterns)) {
		if !validName(id, 1, 64) {
			return Rules{}, errors.New("pattern names must be 1 to 64 ASCII letters, digits, dots, underscores or hyphens including a letter or digit")
		}
		expr := c.Patterns[id]
		if len(expr) > 1024 {
			return Rules{}, fmt.Errorf("pattern %s: limit is 1024 bytes", id)
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return Rules{}, fmt.Errorf("pattern %s: invalid Go regular expression", id)
		}
		prefix, _ := re.LiteralPrefix()
		if len(prefix) < minAnchor || strings.ContainsAny(prefix, "\r\n") || prefix[0] >= 128 || prefix[1] >= 128 || prefix[2] >= 128 {
			return Rules{}, fmt.Errorf("pattern %s: start with a fixed prefix of at least %d ASCII bytes, e.g. acme_[a-z0-9]+", id, minAnchor)
		}
		if re.MatchString(Marker) {
			return Rules{}, fmt.Errorf("pattern %s: matches the redaction marker", id)
		}
		ds = append(ds, detector{id: "custom." + id, anchors: []string{prefix}, match: patternMatcher(re)})
	}
	if !validateOnly {
		r.idx = newIndex(slices.Concat(builtins(), ds))
		r.idx.customStart = len(builtins())
		r.idx.fields = fields
	}
	return r, nil
}

func validName(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	alnum := false
	for i := range len(s) {
		if !isNameByte(s[i]) {
			return false
		}
		alnum = alnum || isAlnum(s[i])
	}
	return alnum
}

// Only the first prefix hit on a line triggers a search. Give regexp the
// original line so boundaries, long tokens and multiple matches work as in Go.
func patternMatcher(re *regexp.Regexp) func(string, int, int, []Finding) ([]Finding, int) {
	return func(line string, _, _ int, out []Finding) ([]Finding, int) {
		for _, m := range re.FindAllStringIndex(line, -1) {
			out = append(out, Finding{Start: m[0], End: m[1]})
		}
		return out, len(line)
	}
}

func (r Rules) hasField(s string) bool {
	if r.idx == nil || r.idx.fields == nil || len(s) < minAnchor || len(s) > maxNameLen {
		return false
	}
	var buf [maxNameLen]byte
	for i := range len(s) {
		buf[i] = lowerASCII(s[i])
	}
	_, ok := r.idx.fields[string(buf[:len(s)])]
	return ok
}
