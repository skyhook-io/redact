package engine

import "strings"

// A token preview can still expose both ends of the credential. Require
// the provider prefix and an explicit mask before accepting a short body.
func tokenFragmentDetector() detector {
	return detector{
		id: "token-fragment",
		anchors: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_",
			"sk_live_", "sk_test_", "rk_live_", "rk_test_"},
		match: matchTokenFragment,
	}
}

func matchTokenFragment(line string, from, at int, out []Finding) ([]Finding, int) {
	stripe := line[at] != 'g'
	if (at == 0 || line[at-1] != '_') && !startsAt(line, at) {
		return out, at + 1
	}
	body, full := at+len("ghp_"), 32
	if stripe {
		body, full = at+len("sk_live_"), 24
	}
	i := body
	for i < len(line) && isAlnum(line[i]) {
		i++
	}
	if i-body < 8 || !strings.HasPrefix(line[i:], "***") && !strings.HasPrefix(line[i:], "•••") {
		return out, at + 1
	}
	complete := i-body >= full
	mask := i
	hasSuffix := false
suffix:
	for i < len(line) {
		switch {
		case isAlnum(line[i]):
			hasSuffix = true
			i++
		case line[i] == '*':
			i++
		case strings.HasPrefix(line[i:], "•"):
			i += len("•")
		default:
			break suffix
		}
	}
	// Leave Markdown emphasis around a complete token to the full-token
	// detector so --ids uses the same bytes as the unformatted token.
	if complete && (!hasSuffix || strings.HasSuffix(line[:at], "***") && (at == 3 || line[at-4] != '*') &&
		strings.HasPrefix(line[mask:], "***") && !strings.ContainsAny(line[mask+3:i], "*•")) {
		return out, at + 1
	}
	if isMask(line[body:i]) {
		return out, at + 1
	}
	return append(out, Finding{Start: at, End: i}), at + 1
}
