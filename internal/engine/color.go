package engine

import (
	"sort"
	"strings"
)

// cut is a piece of a text that was taken out: before is where the piece was in
// what is left, and taken how many bytes were taken out up to there.
type cut struct{ before, taken int }

// uncolored returns text without its terminal sequences, such as the colors
// that a logger puts between a name and its value, and where they were. It also
// takes out those that were escaped, as in JSON: \u001b[32m.
// The last result lets the caller skip checking for other escapes.
func uncolored(text string) (string, []cut, bool) {
	raw := strings.Contains(text, "\x1b[")
	slashes := strings.IndexByte(text, '\\') >= 0
	escaped := slashes && (strings.Contains(text, `\u001b[`) || strings.Contains(text, `\u001B[`) || strings.Contains(text, `\x1b[`) || strings.Contains(text, `\033[`))
	if !raw && !escaped {
		return text, nil, slashes
	}
	var out strings.Builder
	out.Grow(len(text))
	var cuts []cut
	last, taken := 0, 0
	for i := 0; i < len(text); {
		end, ok := sequence(text, i)
		if !ok {
			i = end
			continue
		}
		out.WriteString(text[last:i])
		taken += end - i
		cuts = append(cuts, cut{out.Len(), taken})
		last, i = end, end
	}
	out.WriteString(text[last:])
	return out.String(), cuts, slashes
}

// sequence reports whether a terminal sequence starts at i, and returns its end
// or else the next place to look at.
func sequence(text string, i int) (end int, ok bool) {
	j := i + 1
	switch text[i] {
	case '\x1b':
	case '\\':
		for j < len(text) && text[j] == '\\' {
			j++
		}
		switch rest := text[j:]; {
		case len(rest) >= 5 && rest[0] == 'u' && eqFold(rest[1:5], "001b"):
			j += 5
		case len(rest) >= 3 && (rest[0] == 'x' && eqFold(rest[1:3], "1b") || rest[:3] == "033"):
			j += 3
		default:
			return j, false
		}
	default:
		return j, false
	}
	if j >= len(text) || text[j] != '[' {
		return j, false
	}
	for j++; j < len(text) && (isDigit(text[j]) || text[j] == ';' || text[j] == '?'); j++ {
	}
	// Colors, and what moves the cursor or clears a line.
	if j < len(text) && strings.IndexByte("mKJHABCDGhl", text[j]) >= 0 {
		return j + 1, true
	}
	return j, false
}

// originalOffset includes every cut up to and including pos.
func originalOffset(cuts []cut, pos int) int {
	if n := sort.Search(len(cuts), func(k int) bool { return cuts[k].before > pos }); n > 0 {
		return pos + cuts[n-1].taken
	}
	return pos
}

// restore moves findings in an uncolored text to where they are in the text
// itself. A color right before or after one is not part of it.
func restore(fs []Finding, cuts []cut) {
	for i := range fs {
		f := &fs[i]
		start := originalOffset(cuts, f.Start)
		if f.Start == f.End {
			f.End = start
		} else {
			// Map the last included byte so a trailing color stays outside.
			f.End = originalOffset(cuts, f.End-1) + 1
		}
		f.Start = start
	}
}
