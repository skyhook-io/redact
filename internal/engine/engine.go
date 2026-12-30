// Package engine finds and hides secrets in text and in JSON-style data.
//
// Text is handled one line at a time. One pass looks for anchors, the literal
// strings every secret it knows comes with (ghp_, password). Each anchor found
// is handed to its detectors, which look only around that place. Detectors see
// the original text, never each other's output, so their order does not matter.
// What spans lines, such as a private key, is handled by block.
package engine

import (
	"cmp"
	"slices"
	"strings"
	"sync"
)

// Marker replaces a secret.
const Marker = "[REDACTED]"

// Finding is one thing to hide: the bytes [Start, End) of the text.
type Finding struct {
	Rule       string // id of the detector that found it
	Start, End int
	// with replaces the bytes, when it is not Marker.
	with    string
	hasWith bool
	// opens says that what follows on the next lines belongs to it. The
	// finding may then be empty.
	opens opens
}

type opens uint8

const (
	opensNothing  opens = iota
	opensKey            // a private key
	opensPair           // the value of a name/value pair
	opensText           // a YAML block scalar, such as password: |
	opensValue          // a value on the next line
	opensQuoted         // the rest of a value in quotes
	opensManifest       // a Kubernetes Secret
	opensPuTTY          // the private part of a PuTTY key
	opensEncoded        // base64 that goes on
	opensItem           // the value of a flag, as the next item of a list
	opensCSRF           // a CSRF token in a Django debug table
	opensSession        // a session key in the same table
	opensPassword       // password label outside a structured field
	opensHeaders        // the values of an HTTP header, as a list
)

// detector finds one kind of secret near its anchors.
type detector struct {
	id string
	// anchors are literals of three bytes or more, all in one line. The detector runs only where
	// the text holds one of them. With fold they are lower case and match
	// ASCII letters of any case.
	anchors []string
	fold    bool
	// Custom fields use matchField with the scanner's per-line quote
	// cursor and leave match nil. For all other detectors,
	// match looks at the anchor at line[at:] and appends what it finds to out.
	// It must not look for the start of a name or token before from. It
	// returns the first position still to be considered: anchors before it are
	// skipped, and it is the next call's from.
	//
	// Reading ahead is fine as long as the total over a line stays
	// proportional to its length.
	match func(line string, from, at int, out []Finding) ([]Finding, int)
}

// maxDetectors bounds the resume marks kept on the stack.
const maxDetectors = 448

var builtins = sync.OnceValue(func() []detector {
	return slices.Concat(commandDetectors(), manifestDetectors(), contextDetectors(), tokenDetectors(), pemDetectors())
})

var std = sync.OnceValue(func() *index { return newIndex(builtins()) })

// Text returns text with the secrets in it replaced.
func Text(text string) string { return Rules{}.Text(text) }

func (r Rules) Text(text string) string {
	var b block
	return r.render(text, r.index().find(text, &b, r.known))
}

// Find returns what Text hides, sorted by position. Findings may overlap.
func Find(text string) []Finding { return Rules{}.Find(text) }

func (r Rules) Find(text string) []Finding {
	var b block
	fs := r.index().find(text, &b, r.known)
	sortFindings(fs)
	return slices.Compact(fs)
}

func sortFindings(fs []Finding) {
	slices.SortStableFunc(fs, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End), strings.Compare(a.Rule, b.Rule))
	})
}

// Stream redacts text that arrives line by line. The zero value is ready.
type Stream struct {
	Rules Rules
	b     block
	// held are the first lines of a Kubernetes object whose kind is not known
	// yet. indent is the column of its fields, and field the last one.
	held   []byte
	indent int
	field  string
	// last is where the last object in a list's items starts in held, and
	// lastIndent and lastField are its indent and field. lastIndent is -1 if
	// there is none. lastVersioned is versioned for it.
	last, lastIndent int
	lastField        string
	lastVersioned    bool
	// dashes says that the objects in the list start with a dash, as in YAML.
	dashes bool
	// versioned says that held has the object's apiVersion.
	versioned bool
}

// Next takes the next line, with its line break if it has one, and returns the
// lines that can be redacted now: usually that one, none, or several. Rest
// returns what is left at the end. Each result goes to Text or Find once.
func (s *Stream) Next(line string) string {
	key, col, blank := manifestField(line)
	before := ""
	if !blank && len(s.held) > 0 && (col < s.indent || col == s.indent && lineStart(line) < col) {
		before = s.Rest() // another object, or item of a list
	}
	holding := len(s.held) > 0
	inItem := holding && s.field == "items" && col > s.indent
	starts := !holding && startsData(line, key)
	if key == "apiVersion" {
		starts = !holding || !inItem && !(col > s.indent && (holdsFields(s.field) || s.field == "apiVersion")) && (col > s.indent || s.versioned)
		s.versioned = s.versioned && holding || starts || col == s.indent
	}
	if starts {
		before += s.Rest()
		s.held = append(s.held, line...)
		s.indent, s.field, s.lastIndent, s.versioned, s.dashes = col, strings.Clone(key), -1, key == "apiVersion", false
		return before
	}
	if !holding {
		return before + line
	}
	if dash := lineStart(line) < col; !blank && inItem && (dash || key == "apiVersion" && !s.dashes) && (s.lastIndent < 0 || col <= s.lastIndent) {
		s.last, s.lastIndent, s.lastVersioned, s.dashes = len(s.held), col, false, dash
	}
	s.held = append(s.held, line...)
	if !blank && col == s.indent {
		s.field = strings.Clone(key)
	} else if !blank && col == s.lastIndent {
		s.lastField = strings.Clone(key)
		s.lastVersioned = s.lastVersioned || key == "apiVersion"
	}
	if len(s.held) > maxManifest && s.lastIndent > 0 {
		// The list is too long, but its last object need not be.
		before = string(s.held[:s.last])
		s.held = append(s.held[:0], s.held[s.last:]...)
		s.indent, s.field, s.lastIndent, s.versioned = s.lastIndent, s.lastField, -1, s.lastVersioned
	}
	if len(s.held) <= maxManifest && (blank || col > s.indent || col == s.indent && key != "kind" && isSecretField(key)) {
		return before
	}
	return before + s.Rest()
}

// Rest returns the lines still held back.
func (s *Stream) Rest() string {
	lines := string(s.held)
	s.held = s.held[:0]
	return lines
}

// Text redacts what Next or Rest returned. The results, joined, are what the
// function Text returns for all the lines together, unless one Kubernetes
// object is longer than maxManifest.
func (s *Stream) Text(lines string) string { return s.Rules.render(lines, s.Find(lines)) }

// Find returns what Text hides. Use one of the two.
func (s *Stream) Find(lines string) []Finding {
	return s.Rules.index().find(lines, &s.b, s.Rules.known)
}

// Lines redacts the lines of one text one at a time. The zero value is ready.
type Lines struct {
	Rules Rules
	b     block
}

// Next returns a line, without its line break, with the secrets in it replaced.
func (l *Lines) Next(line string) string {
	out := l.Rules.render(line+"\n", l.Rules.index().find(line+"\n", &l.b, l.Rules.known))
	if out == "" && line != "" {
		return Marker // a line in the middle of a secret
	}
	return strings.TrimSuffix(out, "\n")
}

// find runs all detectors on the original text before any replacements.
// b carries an unfinished block from one call to the next. Only sort and
// compact duplicate detections for reporting. When rendering, insertion
// order breaks ties (e.g. a quoted numeric field and a registered literal).
func (x *index) find(text string, b *block, known *secrets) []Finding {
	plain, cuts, slashes := uncolored(text)
	if known == nil && cuts == nil && !slashes {
		return x.findPlain(text, b, nil)
	}
	out := x.findPlain(plain, b, nil)
	if known != nil {
		out = known.find(plain, out, false)
	}
	if slashes {
		out = x.findEscaped(plain, known, out)
	}
	if cuts != nil {
		restore(out, cuts)
		if known != nil {
			// A registered literal may itself include a terminal sequence.
			out = known.find(text, out, false)
		}
	}
	return out
}

// findPlain is find for a text without terminal sequences.
func (x *index) findPlain(text string, b *block, out []Finding) []Finding {
	b.budget = 8*len(text) + 1<<20
	for i := 0; i < len(text); {
		limit := len(text)
		if b.pending.kind != opensNothing || b.pending.pairCol != 0 {
			limit = lineEnd(text, i)
			out = b.pending.next(text[i:limit], i, out)
		}
		if b.kind != opensNothing {
			end := lineEnd(text, i)
			var skip bool
			if out, skip = b.next(text[i:end], i, out); skip {
				// The built-in block owns this line. Custom rules still see it.
				if x.customStart > 0 {
					b.customOnly = true
					_, out = x.scan(text, i, end, b, out)
					b.customOnly = false
				}
				i = end
				continue
			}
			limit = end
		}
		i, out = x.scan(text, i, limit, b, out)
	}
	return out
}

// lineEnd returns the offset after the line break of the line at i.
func lineEnd(text string, i int) int {
	if j := strings.IndexByte(text[i:], '\n'); j >= 0 {
		return i + j + 1
	}
	return len(text)
}

// scan runs the detectors on text[start:limit], whole lines, and returns where
// it stopped: at limit, or after the line in which a block opened.
// A nil block scans a single decoded line for inline values only.
func (x *index) scan(text string, start, limit int, b *block, out []Finding) (int, []Finding) {
	// Most lines have no anchor, and then run's resume marks are not needed.
	for i := x.next(text, start, limit); i < limit; i = x.next(text, i+1, limit) {
		for _, e := range x.at(text, i) {
			if e.find(text, start, i, limit) >= 0 {
				return x.run(text, start, i, limit, b, out)
			}
		}
	}
	return limit, out
}

// run is scan from the first anchor on, which is at i.
func (x *index) run(text string, start, i, limit int, b *block, out []Finding) (int, []Finding) {
	var resume [maxDetectors]int
	var quotes quoteCursor
	var password span
	opened := false // a block, on this line
	// The current line is text[bol:eol], found when its first anchor is.
	bol, eol := start, -1
	for ; i < limit; i = x.next(text, i+1, limit) {
		for _, e := range x.at(text, i) {
			at := e.find(text, start, i, limit)
			if at < resume[e.detector] || b != nil && b.customOnly && e.detector < x.customStart {
				continue
			}
			// The JSON matcher decodes its own strings from the original line.
			if b == nil && x.detectors[e.detector].id == "json-log" {
				continue
			}
			// In the decoded view of app:pass\u003dword@host, treating
			// pass= as a field would swallow the host and skip later
			// assignments in the query. The URL rule owns this span.
			if at >= password.start && at < password.end && x.detectors[e.detector].id == "named-value" {
				continue
			}
			if at >= eol {
				quotes = quoteCursor{}
				if j := strings.LastIndexByte(text[max(bol, eol, 0):at], '\n'); j >= 0 {
					bol = max(bol, eol, 0) + j + 1
				} else if eol >= 0 {
					bol = eol
				}
				if j := strings.IndexByte(text[at:limit], '\n'); j >= 0 {
					eol = at + j
				} else {
					eol = limit
				}
			}
			line := text[bol:eol]
			if n := len(line) - 1; line[n] == '\r' && bol+n > at {
				line = line[:n]
			}
			n := len(out)
			var r int
			if match := x.detectors[e.detector].match; match != nil {
				out, r = match(line, max(resume[e.detector]-bol, 0), at-bol, out)
			} else {
				out, r = matchField(line, at-bol, len(e.anchor), out, &quotes)
			}
			resume[e.detector] = bol + r
			for j := n; j < len(out); j++ {
				out[j].Rule = x.detectors[e.detector].id
				out[j].Start += bol
				out[j].End += bol
			}
			if b == nil && len(out) > n && out[n].Rule == "url-password" {
				password = span{out[n].Start, out[n].End}
			}
			if len(out) == n || out[len(out)-1].opens == opensNothing {
				continue
			}
			f := out[len(out)-1]
			if f.Start == f.End {
				out = out[:len(out)-1]
			}
			if b == nil {
				continue
			}
			if f.Rule == customField {
				// A line inside a YAML block is data, even if the text
				// itself looks like the start of a new field.
				if b.pending.kind != opensText && b.pending.kind != opensQuoted {
					b.pending.start(line, f.opens, f.Start-bol)
				}
				limit = min(limit, eol+1)
				continue
			}
			if b.kind == opensManifest && !b.manifest.endsAt(f.opens, f.Start-bol) || opened && b.kind != opensPair && b.kind != opensManifest {
				continue // password: | # key: password
			}
			opened = true
			b.start(line, f.opens, f.Start-bol)
			limit = min(limit, eol+1)
			if f.opens == opensManifest {
				out = b.manifest.above(text, bol, &b.budget, out)
			}
		}
	}
	return limit, out
}

// render replaces each finding in text, and overlapping or touching ones
// together. It sorts fs.
func (r Rules) render(text string, fs []Finding) string {
	if len(fs) == 0 {
		return text
	}
	slices.SortStableFunc(fs, func(a, b Finding) int { return cmp.Compare(a.Start, b.Start) })
	var b strings.Builder
	b.Grow(len(text) + len(Marker))
	last := 0
	for i := 0; i < len(fs); {
		f := fs[i]
		key := r.IDs
		if key != nil && f.Rule == "private-key" {
			key = nil // the first line can be just a shared PEM header
		}
		with := Marker
		if f.hasWith {
			with = f.with
		}
		for i++; i < len(fs) && fs[i].Start <= f.End; i++ {
			g := fs[i]
			if key != nil && g.Rule == "private-key" {
				key = nil
			}
			switch {
			case g.hasWith && g.with == "" && g.Start == f.Start && g.End >= f.End:
				with = "" // a line removed as a whole, with a secret in it
			case with == "" && !g.hasWith && g.End > f.End:
				with = Marker
			}
			f.End = max(f.End, g.End)
		}
		b.WriteString(text[last:f.Start])
		if key != nil && with != "" {
			// Hash once after merging. A numeric value may need quotes
			// around the replacement to keep the result valid JSON.
			marker := key.marker(text[f.Start:f.End])
			if with == Marker {
				with = marker
			} else {
				with = strings.Replace(with, Marker, marker, 1)
			}
		}
		b.WriteString(with)
		last = f.End
	}
	b.WriteString(text[last:])
	return b.String()
}
