package engine

import (
	"slices"
	"strings"
)

// minJWTPart is the length, in base64url, of the shortest JSON object with
// something in it: {"a":1}.
const minJWTPart = 10

// jwtEnd returns the end of the JSON Web Token at line[i:], if there is one. A
// signed token has three parts, the first two JSON objects, see startsJSON;
// without a signature the last one is empty. An encrypted one has a header
// and four more parts, of which the second may be empty.
func jwtEnd(line string, i int) (end int, ok bool) {
	var parts [5]string
	var ends [5]int
	n := 0
	for end = i; n < len(parts); n++ {
		start := end
		for end < len(line) && isBase64URL(line[end]) {
			end++
		}
		parts[n] = line[start:end]
		for pad := 0; pad < 2 && end > start && end < len(line) && line[end] == '='; pad++ {
			end++
		}
		ends[n] = end
		if n == 0 && (len(parts[0]) < minJWTPart || !startsJSON(parts[0])) {
			return 0, false
		}
		if end == len(line) || line[end] != '.' {
			n++
			break
		}
		end++
	}
	if n == 5 && len(parts[2]) >= minJWTPart && len(parts[4]) >= minJWTPart {
		return ends[4], true
	}
	if n >= 3 && len(parts[1]) >= minJWTPart && startsJSON(parts[1]) {
		return ends[2], true
	}
	return 0, false
}

// jsonStarts are {", and { with a space or a line break after it, in base64url.
var jsonStarts = []string{"eyJ", "eyAi", "ewog", "ew0K"}

func startsJSON(s string) bool {
	return slices.ContainsFunc(jsonStarts, func(start string) bool { return strings.HasPrefix(s, start) })
}

func isBase64URL(c byte) bool { return isAlnum(c) || c == '-' || c == '_' }

func jwtDetector() detector {
	return detector{id: "jwt", anchors: jsonStarts, match: matchJWT}
}

func matchJWT(line string, from, at int, out []Finding) ([]Finding, int) {
	if !startsAt(line, at) {
		return out, at + 1
	}
	if end, ok := jwtEnd(line, at); ok {
		return append(out, Finding{Start: at, End: end}), end
	}
	// Another token can start in any part but this one, so that no byte is
	// read more than five times.
	for at < len(line) && isBase64URL(line[at]) {
		at++
	}
	return out, at
}
