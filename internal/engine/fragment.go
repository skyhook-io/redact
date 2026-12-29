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
	if !startsAt(line, at) {
		return out, at + 1
	}
	body := at + len("ghp_")
	if line[at] != 'g' {
		body = at + len("sk_live_")
	}
	i := body
	for i < len(line) && isAlnum(line[i]) {
		i++
	}
	if i-body < 8 || !strings.HasPrefix(line[i:], "***") && !strings.HasPrefix(line[i:], "•••") {
		return out, at + 1
	}
suffix:
	for i < len(line) {
		switch {
		case line[i] == '*' || isAlnum(line[i]):
			i++
		case strings.HasPrefix(line[i:], "•"):
			i += len("•")
		default:
			break suffix
		}
	}
	return append(out, Finding{Start: at, End: i}), at + 1
}
