// Package grade evaluates redaction outputs against marked secret spans,
// harmless keep cases, and expected JSON objects.
package grade

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Span is a half-open byte range [Start, End) in the input text.
type Span struct {
	Start, End int
}

// SecretStatus classifies how thoroughly one marked secret was hidden.
type SecretStatus uint8

const (
	StatusHidden SecretStatus = iota
	StatusPartly
	StatusShown
)

func (s SecretStatus) String() string {
	switch s {
	case StatusHidden:
		return "hidden"
	case StatusPartly:
		return "partly"
	case StatusShown:
		return "shown"
	default:
		return "unknown"
	}
}

// SecretGrade is the per-occurrence verdict for one marked secret.
type SecretGrade struct {
	Span     Span
	Status   SecretStatus
	HasName  bool
	Name     string
	NameKept bool
}

// TextResult is the grading outcome for one text or keep case.
type TextResult struct {
	Keep          bool
	Err           error
	Unchanged     bool
	Changed       bool
	Named         bool // a keep case with a value under a secret's name
	Secrets       []SecretGrade
	UnmarkedBytes int
	UnmarkedKept  int
}

// TextLost returns the fraction of unmarked bytes that did not survive in order.
func (r TextResult) TextLost() float64 {
	if r.UnmarkedBytes == 0 {
		return 0
	}
	return float64(r.UnmarkedBytes-r.UnmarkedKept) / float64(r.UnmarkedBytes)
}

var secretName = regexp.MustCompile(`(?i)(passw(or)?d|pwd|secret|token|api[_-]?key|access[_-]?key|credential|authorization)([a-z0-9_-]*)["'\\]*\s*(:=|=>|[:=])\s*["'\\]*[^\s"'\\]`)

// ValueUnderSecretName reports whether a line its author calls harmless has a
// value under a name such as API_KEY. Such lines test that a scanner reports
// only keys that are valid, for example with one character missing. A redactor
// hides the value whether it is a valid key or not, so they are counted apart.
// The check is one plain expression, the same for every tool.
func ValueUnderSecretName(text string) bool {
	return slices.ContainsFunc(secretName.FindAllStringSubmatch(text, -1), func(m []string) bool {
		return !notSecret.MatchString(m[3])
	})
}

// notSecret matches the end of names like secretName, password_file and
// token_count, whose value is no secret.
var notSecret = regexp.MustCompile(`(?i)(name|file|path|dir|ref|id|url|uri|type|count|limit|length|ttl|expiry|expires|expires_in|enabled|required|policy)s?$`)

// Failed reports whether the tool missed any secret, lost the name beside it,
// altered a keep case, or errored.
func (r TextResult) Failed() bool {
	if r.Err != nil {
		return true
	}
	if r.Keep {
		return r.Changed
	}
	for _, s := range r.Secrets {
		if s.Status != StatusHidden {
			return true
		}
		if s.HasName && !s.NameKept {
			return true
		}
	}
	return false
}

// CountText returns how many normalized secret spans a text case has and
// whether it is a harmless keep case.
func CountText(input string, secrets []Span) (int, bool) {
	if len(secrets) == 0 {
		return 0, true
	}
	spans := normalizeSpans(input, secrets)
	return len(spans), len(spans) == 0
}

// GradeText evaluates output against input and its marked secret spans.
//
// Each secret is judged by aligning output to input through the unmarked text
// around it, never by searching the whole output for the secret value.
func GradeText(input string, secrets []Span, output string, err error) TextResult {
	if err != nil {
		return TextResult{Keep: len(secrets) == 0, Err: err}
	}
	res, _ := gradeText(input, secrets, output)
	return res
}

func gradeTextWithChanged(input string, secrets []Span, output string) (TextResult, []changedSegment) {
	return gradeText(input, secrets, output)
}

type changedSegment struct {
	got  string
	orig string // original text of this segment, or "" for inserted/extra text
}

func secretInChanged(secret string, changed []changedSegment) bool {
	for _, ch := range changed {
		if secretInSegment(secret, ch) {
			return true
		}
	}
	return false
}

func secretInSegment(secret string, ch changedSegment) bool {
	got := stripKnownMarkers(ch.got)
	if len(secret) >= 4 {
		if ch.orig == "" {
			return strings.Contains(got, secret)
		}
		return strings.Count(got, secret) > strings.Count(ch.orig, secret)
	}
	return got == secret && ch.orig != secret
}

func gradeText(input string, secrets []Span, output string) (TextResult, []changedSegment) {
	if len(secrets) == 0 {
		return TextResult{
			Keep:      true,
			Unchanged: output == input,
			Changed:   output != input,
		}, nil
	}

	spans := normalizeSpans(input, secrets)
	if len(spans) == 0 {
		return TextResult{
			Keep:      true,
			Unchanged: output == input,
			Changed:   output != input,
		}, nil
	}

	output = plainMarkers(input, output)
	k := len(spans)
	unmarked := make([]string, k+1)
	unmarked[0] = input[:spans[0].Start]
	for i := 1; i < k; i++ {
		unmarked[i] = input[spans[i-1].End:spans[i].Start]
	}
	unmarked[k] = input[spans[k-1].End:]

	totalUnmarked := 0
	for _, u := range unmarked {
		totalUnmarked += len(u)
	}

	// Fast path when output is completely unchanged.
	if output == input {
		grades := make([]SecretGrade, k)
		for i, sp := range spans {
			name, hasName := extractKeyName(unmarked[i])
			grades[i] = SecretGrade{
				Span:     sp,
				Status:   StatusShown,
				HasName:  hasName,
				Name:     name,
				NameKept: hasName,
			}
		}
		return TextResult{
			Secrets:       grades,
			UnmarkedBytes: totalUnmarked,
			UnmarkedKept:  totalUnmarked,
		}, nil
	}

	uStart, uEnd, kept := alignUnmarked(input, spans, unmarked, output)
	keptTotal := 0
	for _, n := range kept {
		keptTotal += n
	}

	var changed []changedSegment
	if uStart[0] > 0 {
		changed = append(changed, changedSegment{got: output[:uStart[0]]})
	}
	if uEnd[k] < len(output) {
		changed = append(changed, changedSegment{got: output[uEnd[k]:]})
	}
	for m := 0; m <= k; m++ {
		if seg := output[uStart[m]:uEnd[m]]; seg != unmarked[m] && seg != "" {
			changed = append(changed, changedSegment{got: seg, orig: unmarked[m]})
		}
	}

	grades := make([]SecretGrade, k)
	for i := 0; i < k; {
		// Group touching secrets, and secrets whose intervening separator did
		// not align at all, into one shared replacement slice.
		j := i
		for j+1 < k && (unmarked[j+1] == "" || (kept[j+1] == 0 && uStart[j+1] == uEnd[j])) {
			j++
		}
		repStart := uEnd[i]
		repEnd := uStart[j+1]
		if repEnd < repStart {
			repEnd = repStart
		}
		rep := output[repStart:repEnd]
		origRep := input[spans[i].Start:spans[j].End]
		if rep != "" && rep != origRep {
			changed = append(changed, changedSegment{got: rep, orig: origRep})
		}

		for m := i; m <= j; m++ {
			sec := input[spans[m].Start:spans[m].End]
			status := classifySecret(sec, rep)
			name, hasName := extractKeyName(unmarked[m])
			nameKept := false
			if hasName {
				segStart := uStart[m]
				segEnd := uEnd[m]
				if segStart >= 0 && segEnd >= segStart && segEnd <= len(output) {
					seg := output[segStart:segEnd]
					if nl := strings.LastIndexByte(seg, '\n'); nl >= 0 {
						seg = seg[nl+1:]
					}
					nameKept = strings.Contains(seg, name)
				}
			}
			grades[m] = SecretGrade{
				Span:     spans[m],
				Status:   status,
				HasName:  hasName,
				Name:     name,
				NameKept: nameKept,
			}
		}
		i = j + 1
	}

	// A whole secret that is still readable in the output at a place where
	// the input did not have it cannot count as hidden or partly hidden.
	for m := range grades {
		if grades[m].Status == StatusShown {
			continue
		}
		sec := input[spans[m].Start:spans[m].End]
		if secretInChanged(sec, changed) {
			grades[m].Status = StatusShown
		}
	}

	var scrubbedOut, allowedInput string
	builtWhole := false
	for m := range grades {
		if grades[m].Status == StatusShown {
			continue
		}
		sec := input[spans[m].Start:spans[m].End]
		if len(sec) < 4 {
			continue
		}
		if !builtWhole {
			scrubbedOut = stripKnownMarkers(output)
			var b strings.Builder
			b.Grow(len(input))
			pos := 0
			for n, sp := range spans {
				b.WriteString(input[pos:sp.Start])
				if grades[n].Status == StatusShown {
					b.WriteString(input[sp.Start:sp.End])
				} else {
					b.WriteByte(0)
				}
				pos = sp.End
			}
			b.WriteString(input[pos:])
			allowedInput = b.String()
			builtWhole = true
		}
		if strings.Count(scrubbedOut, sec) > strings.Count(allowedInput, sec) {
			grades[m].Status = StatusShown
		}
	}

	return TextResult{
		Secrets:       grades,
		UnmarkedBytes: totalUnmarked,
		UnmarkedKept:  keptTotal,
	}, changed
}

func normalizeSpans(input string, spans []Span) []Span {
	out := make([]Span, 0, len(spans))
	for _, s := range spans {
		start := max(0, min(s.Start, len(input)))
		end := max(start, min(s.End, len(input)))
		if end > start {
			out = append(out, Span{Start: start, End: end})
		}
	}
	slices.SortFunc(out, func(a, b Span) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	merged := out[:0]
	for _, s := range out {
		if len(merged) > 0 && s.Start < merged[len(merged)-1].End {
			merged[len(merged)-1].End = max(merged[len(merged)-1].End, s.End)
		} else {
			merged = append(merged, s)
		}
	}
	return merged
}

// alignUnmarked maps each unmarked segment U[0..k] onto non-overlapping ranges
// [uStart[j], uEnd[j]) in out and counts how many bytes of U[j] survive in order.
func alignUnmarked(input string, spans []Span, unmarked []string, out string) (uStart, uEnd, kept []int) {
	n := len(unmarked) // k + 1
	uStart = make([]int, n)
	uEnd = make([]int, n)
	kept = make([]int, n)

	// Anchor U[0] at the start of out.
	if unmarked[0] == "" {
		uStart[0], uEnd[0], kept[0] = 0, 0, 0
	} else if strings.HasPrefix(out, unmarked[0]) {
		uStart[0], uEnd[0], kept[0] = 0, len(unmarked[0]), len(unmarked[0])
	} else {
		lcp := commonPrefixLen(unmarked[0], out)
		if lcp == 0 {
			if idx := strings.Index(out, unmarked[0]); idx >= 0 {
				uStart[0], uEnd[0], kept[0] = idx, idx+len(unmarked[0]), len(unmarked[0])
			} else {
				uStart[0], uEnd[0], kept[0] = 0, 0, 0
			}
		} else {
			uStart[0], uEnd[0], kept[0] = 0, lcp, lcp
		}
	}

	// Anchor U[k] at the end of out (not overlapping U[0]).
	last := n - 1
	tailFloor := uEnd[0]
	if unmarked[last] == "" {
		uStart[last], uEnd[last], kept[last] = len(out), len(out), 0
	} else if strings.HasSuffix(out[tailFloor:], unmarked[last]) {
		uStart[last] = len(out) - len(unmarked[last])
		uEnd[last] = len(out)
		kept[last] = len(unmarked[last])
	} else {
		lcs := commonSuffixLen(unmarked[last], out[tailFloor:])
		if lcs > 0 {
			uStart[last] = len(out) - lcs
			uEnd[last] = len(out)
			kept[last] = lcs
		} else if idx := strings.LastIndex(out[tailFloor:], unmarked[last]); idx >= 0 {
			uStart[last] = tailFloor + idx
			uEnd[last] = uStart[last] + len(unmarked[last])
			kept[last] = len(unmarked[last])
		} else {
			uStart[last], uEnd[last], kept[last] = len(out), len(out), 0
		}
	}

	// If U[0] only partially matched via LCP, recover any surviving suffix of
	// U[0] (for example, when a harmless word earlier in U[0] was over-redacted
	// but the key name right before the secret survived), without crossing an
	// intact later unmarked segment.
	if len(unmarked[0]) > kept[0] && uEnd[0] < uStart[last] {
		winEnd := uStart[last]
		for j := 1; j < last; j++ {
			if unmarked[j] != "" {
				if idx := strings.Index(out[uEnd[0]:winEnd], unmarked[j]); idx >= 0 {
					winEnd = uEnd[0] + idx
					break
				}
			}
		}
		remU := unmarked[0][kept[0]:]
		window := out[uEnd[0]:winEnd]
		scrubbed := scrubMarkersSameLen(window)
		if tailLen, pos := matchTail(remU, scrubbed); tailLen >= 2 {
			// Ensure we did not steal bytes belonging to an unredacted or
			// partly-redacted first secret.
			sec0 := input[spans[0].Start:spans[0].End]
			endPos := uEnd[0] + pos + tailLen
			after := out[endPos:winEnd]
			if !strings.Contains(sec0, remU[len(remU)-tailLen:]) || strings.Contains(after, sec0) || hasOnlyMarkers(after) {
				extraKept := countSurvivingInOrder(remU[:len(remU)-tailLen], scrubbed[:pos])
				kept[0] += extraKept + tailLen
				uEnd[0] = endPos
			}
		}
	}

	// Similarly, if U[k] only partially matched via LCS, recover any surviving
	// prefix of U[k] after the last secret, without crossing an intact earlier
	// unmarked segment.
	if len(unmarked[last]) > kept[last] && uEnd[0] < uStart[last] {
		winStart := uEnd[0]
		for j := last - 1; j >= 1; j-- {
			if unmarked[j] != "" {
				if idx := strings.LastIndex(out[winStart:uStart[last]], unmarked[j]); idx >= 0 {
					winStart = winStart + idx + len(unmarked[j])
					break
				}
			}
		}
		remU := unmarked[last][:len(unmarked[last])-kept[last]]
		window := out[winStart:uStart[last]]
		scrubbed := scrubMarkersSameLen(window)
		if headLen, pos := matchHead(remU, scrubbed); headLen >= 2 {
			// Ensure we did not steal bytes belonging to an unredacted or
			// partly-redacted last secret.
			secLast := input[spans[last-1].Start:spans[last-1].End]
			startPos := winStart + pos
			before := out[winStart:startPos]
			if !strings.Contains(secLast, remU[:headLen]) || strings.Contains(before, secLast) || hasOnlyMarkers(before) {
				extraKept := countSurvivingInOrder(remU[headLen:], scrubbed[pos+headLen:])
				kept[last] += headLen + extraKept
				uStart[last] = startPos
			}
		}
	}

	// Align interior segments U[1..k-1] left to right between uEnd[0] and uStart[k].
	cursor := uEnd[0]
	limit := uStart[last]
	for j := 1; j < last; j++ {
		if unmarked[j] == "" {
			uStart[j], uEnd[j], kept[j] = cursor, cursor, 0
			continue
		}
		searchFrom := cursor
		// If the previous secret survived verbatim right at cursor, do not match
		// a short separator inside it.
		prevSec := input[spans[j-1].Start:spans[j-1].End]
		if len(prevSec) > 0 && searchFrom+len(prevSec) <= limit && strings.HasPrefix(out[searchFrom:limit], prevSec) {
			searchFrom += len(prevSec)
		}
		if idx := strings.Index(out[searchFrom:limit], unmarked[j]); idx >= 0 {
			uStart[j] = searchFrom + idx
			uEnd[j] = uStart[j] + len(unmarked[j])
			kept[j] = len(unmarked[j])
			cursor = uEnd[j]
			continue
		}
		// Partial interior match on marker-scrubbed window.
		window := out[searchFrom:limit]
		scrubbed := scrubMarkersSameLen(window)
		minLen := 2
		if len(unmarked[j]) == 1 {
			minLen = 1
		}
		uOff, wOff, mLen := longestCommonSubstr(unmarked[j], scrubbed)
		if mLen >= minLen {
			uStart[j] = searchFrom + wOff
			uEnd[j] = searchFrom + wOff + mLen
			leftKept := countSurvivingInOrder(unmarked[j][:uOff], scrubbed[:wOff])
			rightKept := countSurvivingInOrder(unmarked[j][uOff+mLen:], scrubbed[wOff+mLen:])
			kept[j] = leftKept + mLen + rightKept
			cursor = uEnd[j]
		} else {
			uStart[j], uEnd[j], kept[j] = searchFrom, searchFrom, 0
			cursor = searchFrom
		}
	}

	return uStart, uEnd, kept
}

// classifySecret decides whether secret is shown, partly left, or hidden inside
// its aligned replacement rep.
func classifySecret(secret, rep string) SecretStatus {
	if secret == "" {
		return StatusHidden
	}
	if rep != secret && (rep == "" || isPureMarker(rep)) {
		return StatusHidden // also where the secret is a word of the marker
	}
	if strings.Contains(rep, secret) {
		return StatusShown
	}
	cleaned := stripKnownMarkers(rep)
	if cleaned == "" {
		return StatusHidden
	}
	thresh := partlyThreshold(utf8.RuneCountInString(secret))
	if hasCommonRuneSubstr(secret, cleaned, thresh) {
		return StatusPartly
	}
	return StatusHidden
}

// partlyThreshold returns the minimum surviving piece length (in characters):
// 4 for secrets of 16 or more characters, or ceil(n/4) for shorter secrets.
func partlyThreshold(runeLen int) int {
	if runeLen >= 16 {
		return 4
	}
	if runeLen <= 0 {
		return 1
	}
	return (runeLen + 3) / 4
}

var knownMarkers = []string{
	"[REDACTED ADDRESS]",
	"[REDACTED COORDS]",
	"[REDACTED DISCORD TOKEN]",
	"[REDACTED DISCORD WEBHOOK]",
	"[REDACTED DOB]",
	"[REDACTED IBAN]",
	"[REDACTED ID]",
	"[REDACTED INTERNAL URL]",
	"[REDACTED IPv6]",
	"[REDACTED JWT]",
	"[REDACTED MAILCHIMP KEY]",
	"[REDACTED PERSON]",
	"[REDACTED PRIVATE KEY]",
	"[REDACTED ROUTING]",
	"[REDACTED SENTRY DSN]",
	"[REDACTED SLACK WEBHOOK]",
	"[REDACTED TELEGRAM TOKEN]",
	"[REDACTED TERRAFORM TOKEN]",
	"[REDACTED VIN]",
	"[REDACTED]",
	"<REDACTED>",
	"REDACTED",
}

// hashMarker is the marker of PII-Shield: the first three bytes of a keyed hash
// of the value, in hex.
var hashMarker = regexp.MustCompile(`\[HIDDEN:[0-9a-f]{6}\]`)

// plainMarkers replaces markers with a hash in output by a fixed one, so that
// characters of the hash are not taken for a piece of the secret. An output
// whose input already had such a marker stays as it is.
func plainMarkers(input, output string) string {
	if hashMarker.MatchString(input) {
		return output
	}
	return hashMarker.ReplaceAllLiteralString(output, "[REDACTED]")
}

func isPureMarker(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return true
	}
	for _, m := range knownMarkers {
		if trimmed == m {
			return true
		}
	}
	// Pure run of mask characters (* or x-only? Only * to avoid masking real 'xxx' secrets).
	allStar := true
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] != '*' {
			allStar = false
			break
		}
	}
	return allStar
}

// hasOnlyMarkers reports whether s holds at least one known marker (or run of
// 3+ asterisks) and nothing else apart from whitespace.
func hasOnlyMarkers(s string) bool {
	stripped := stripKnownMarkers(s)
	return strings.ContainsRune(stripped, 0) && strings.Trim(stripped, "\x00 \t\r\n") == ""
}

// stripKnownMarkers removes fixed replacement markers from rep, replacing them
// with a NUL separator so characters on opposite sides of a marker cannot join
// into a fake contiguous match against the secret.
func stripKnownMarkers(rep string) string {
	s := rep
	for _, m := range knownMarkers {
		s = strings.ReplaceAll(s, m, "\x00")
	}
	// Replace runs of 3+ asterisks (common mask like *** or **********).
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '*' {
			j := i
			for j < len(s) && s[j] == '*' {
				j++
			}
			if j-i >= 3 {
				b.WriteByte(0)
			} else {
				b.WriteString(s[i:j])
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// scrubMarkersSameLen replaces known fixed markers with NUL bytes of equal
// length so byte offsets in the window remain unchanged.
func scrubMarkersSameLen(s string) string {
	b := []byte(s)
	for _, m := range knownMarkers {
		for off := 0; off < len(b); {
			idx := strings.Index(string(b[off:]), m)
			if idx < 0 {
				break
			}
			for i := 0; i < len(m); i++ {
				b[off+idx+i] = 0
			}
			off += idx + len(m)
		}
	}
	for i := 0; i < len(b); {
		if b[i] == '*' {
			j := i
			for j < len(b) && b[j] == '*' {
				j++
			}
			if j-i >= 3 {
				for k := i; k < j; k++ {
					b[k] = 0
				}
			}
			i = j
			continue
		}
		i++
	}
	return string(b)
}

func commonPrefixLen(a, b string) int {
	n := min(len(a), len(b))
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

func commonSuffixLen(a, b string) int {
	n := min(len(a), len(b))
	i := 0
	for i < n && a[len(a)-1-i] == b[len(b)-1-i] {
		i++
	}
	return i
}

// matchTail finds the longest suffix of a that occurs in b, returning its length
// and its last occurrence position in b.
func matchTail(a, b string) (length, pos int) {
	if len(a) < 2 || len(b) < 2 {
		return 0, -1
	}
	for l := min(len(a), len(b)); l >= 2; l-- {
		suf := a[len(a)-l:]
		if idx := strings.LastIndex(b, suf); idx >= 0 {
			return l, idx
		}
	}
	return 0, -1
}

// matchHead finds the longest prefix of a that occurs in b, returning its length
// and its first occurrence position in b.
func matchHead(a, b string) (length, pos int) {
	if len(a) < 2 || len(b) < 2 {
		return 0, -1
	}
	for l := min(len(a), len(b)); l >= 2; l-- {
		pre := a[:l]
		if idx := strings.Index(b, pre); idx >= 0 {
			return l, idx
		}
	}
	return 0, -1
}

// countSurvivingInOrder counts bytes of u that survive in order inside scrubbed
// window w, requiring matched chunks of at least 2 bytes (or 1 byte when len(u)==1)
// so scattered coincidental letters are not credited.
func countSurvivingInOrder(u, w string) int {
	if len(u) == 0 || len(w) == 0 {
		return 0
	}
	if strings.Contains(w, u) {
		return len(u)
	}
	minLen := 2
	if len(u) == 1 {
		minLen = 1
	}
	uOff, wOff, mLen := longestCommonSubstr(u, w)
	if mLen < minLen {
		return 0
	}
	return mLen + countSurvivingInOrder(u[:uOff], w[:wOff]) + countSurvivingInOrder(u[uOff+mLen:], w[wOff+mLen:])
}

// longestCommonSubstr returns the start offsets and byte length of the longest
// contiguous substring shared by a and b (ignoring NUL bytes in b).
func longestCommonSubstr(a, b string) (aOff, bOff, bestLen int) {
	if len(a) == 0 || len(b) == 0 {
		return 0, 0, 0
	}
	// Cap DP size on huge inputs to keep grading fast.
	if len(a)*len(b) > 2_000_000 {
		return longestCommonSubstrSampled(a, b)
	}
	prev := make([]int, len(b)+1)
	curr := make([]int, len(b)+1)
	for i := 0; i < len(a); i++ {
		ai := a[i]
		for j := 0; j < len(b); j++ {
			if b[j] != 0 && ai == b[j] {
				v := prev[j] + 1
				curr[j+1] = v
				if v > bestLen {
					bestLen = v
					aOff = i + 1 - v
					bOff = j + 1 - v
				}
			} else {
				curr[j+1] = 0
			}
		}
		prev, curr = curr, prev
	}
	return aOff, bOff, bestLen
}

func longestCommonSubstrSampled(a, b string) (aOff, bOff, bestLen int) {
	// Anchor on 8-byte chunks of a and extend matches in both directions.
	const k = 8
	if len(a) < k || len(b) < k {
		return 0, 0, 0
	}
	step := max(1, len(a)/256)
	for i := 0; i+k <= len(a); i += step {
		needle := a[i : i+k]
		if strings.IndexByte(needle, 0) >= 0 {
			continue
		}
		for off := 0; off < len(b); {
			idx := strings.Index(b[off:], needle)
			if idx < 0 {
				break
			}
			bi := off + idx
			ai := i
			for ai > 0 && bi > 0 && b[bi-1] != 0 && a[ai-1] == b[bi-1] {
				ai--
				bi--
			}
			ae, be := i+k, off+idx+k
			for ae < len(a) && be < len(b) && b[be] != 0 && a[ae] == b[be] {
				ae++
				be++
			}
			if ae-ai > bestLen {
				bestLen = ae - ai
				aOff = ai
				bOff = bi
			}
			off = be
		}
	}
	return aOff, bOff, bestLen
}

// hasCommonRuneSubstr reports whether a and b share any contiguous rune
// substring of length n (ignoring NUL runes used as marker separators).
func hasCommonRuneSubstr(a, b string, n int) bool {
	if n <= 0 {
		return false
	}
	ra := []rune(a)
	rb := []rune(b)
	if len(ra) < n || len(rb) < n {
		return false
	}
	if len(ra) > len(rb) {
		ra, rb = rb, ra
	}
	if n <= 4 {
		seen := make(map[[4]rune]struct{}, len(ra)-n+1)
		var key [4]rune
		run := 0
		for i, r := range ra {
			if r == 0 {
				run = 0
				continue
			}
			run++
			if run >= n {
				copy(key[:n], ra[i-n+1:i+1])
				seen[key] = struct{}{}
			}
		}
		if len(seen) == 0 {
			return false
		}
		run = 0
		for i, r := range rb {
			if r == 0 {
				run = 0
				continue
			}
			run++
			if run >= n {
				copy(key[:n], rb[i-n+1:i+1])
				if _, ok := seen[key]; ok {
					return true
				}
			}
		}
		return false
	}
	seen := make(map[string]struct{}, len(ra)-n+1)
	run := 0
	for i, r := range ra {
		if r == 0 {
			run = 0
			continue
		}
		run++
		if run >= n {
			seen[string(ra[i-n+1:i+1])] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return false
	}
	run = 0
	for i, r := range rb {
		if r == 0 {
			run = 0
			continue
		}
		run++
		if run >= n {
			if _, ok := seen[string(rb[i-n+1:i+1])]; ok {
				return true
			}
		}
	}
	return false
}

// extractKeyName inspects the unmarked text immediately before a secret and
// returns the key, header, or flag name beside it, if one is present.
func extractKeyName(before string) (string, bool) {
	if nl := strings.LastIndexByte(before, '\n'); nl >= 0 {
		before = before[nl+1:]
	}
	s := strings.TrimRight(before, " \t")
	if s == "" {
		return "", false
	}

	// Strip an opening quote around the value, including JSON-escaped quotes.
	hadQuote := false
	if strings.HasSuffix(s, `\"`) {
		s = s[:len(s)-2]
		hadQuote = true
	} else if c := s[len(s)-1]; c == '"' || c == '\'' || c == '`' {
		s = s[:len(s)-1]
		hadQuote = true
	}
	trimmed := strings.TrimRight(s, " \t")
	spaced := (!hadQuote && len(s) < len(before)) || (hadQuote && len(trimmed) < len(s))
	s = trimmed
	if s == "" {
		return "", false
	}

	// CLI flag directly before the value: --password <secret> or --password "<secret>".
	if spaced {
		if flag, ok := trailingFlag(s); ok {
			return flag, true
		}
	}

	// Header auth scheme directly before the value: Authorization: Bearer <secret>.
	if spaced {
		if trimmed, ok := stripAuthScheme(s); ok {
			s = trimmed
		}
	}

	// Assignment or header separator: =, :, :=, =>.
	sep := false
	for _, tok := range []string{":=", "=>", "=", ":"} {
		if strings.HasSuffix(s, tok) {
			s = strings.TrimRight(s[:len(s)-len(tok)], " \t")
			sep = true
			break
		}
	}
	if !sep || s == "" {
		return "", false
	}

	// Ignore URL userinfo (scheme://user:pass@host) where // precedes user.
	if strings.HasSuffix(s, "://") {
		return "", false
	}

	// Strip a closing quote around a JSON/YAML key name.
	if strings.HasSuffix(s, `\"`) {
		s = s[:len(s)-2]
	} else if c := s[len(s)-1]; c == '"' || c == '\'' || c == '`' {
		s = s[:len(s)-1]
	}
	if s == "" {
		return "", false
	}

	// Walk back over the key identifier.
	end := len(s)
	start := end
	for start > 0 && isKeyChar(s[start-1]) {
		start--
	}
	name := s[start:end]
	// Reject URL userinfo like postgres://app: where // sits right before app.
	if start >= 2 && s[start-2:start] == "//" {
		return "", false
	}
	if len(name) < 2 || !hasLetter(name) {
		return "", false
	}
	return name, true
}

func trailingFlag(s string) (string, bool) {
	end := len(s)
	start := end
	for start > 0 && isKeyChar(s[start-1]) {
		start--
	}
	tok := s[start:end]
	if strings.HasPrefix(tok, "--") && len(tok) >= 4 && hasLetter(tok) {
		return tok, true
	}
	return "", false
}

func stripAuthScheme(s string) (string, bool) {
	end := len(s)
	start := end
	for start > 0 && isKeyChar(s[start-1]) {
		start--
	}
	word := strings.ToLower(s[start:end])
	switch word {
	case "bearer", "basic", "token", "apikey", "api-key", "ssws":
		rest := strings.TrimRight(s[:start], " \t")
		if strings.HasSuffix(rest, ":") {
			return rest, true
		}
	}
	return s, false
}

func isKeyChar(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') || c == '_' || c == '-' || c == '.'
}

func hasLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		if ('a' <= s[i] && s[i] <= 'z') || ('A' <= s[i] && s[i] <= 'Z') {
			return true
		}
	}
	return false
}
