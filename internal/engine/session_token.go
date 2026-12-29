package engine

import "strings"

// AWS STS tokens vary in length. Recognize the origin_sec form even
// without a field name. Scan past JSON and URL escapes without a fixed
// token window, since a partly masked token would leave its tail visible.
// https://docs.aws.amazon.com/finspace/latest/userguide/interacting-with-kdb-clusters.html
func matchAWSSessionToken(line string, from, at int, out []Finding) ([]Finding, int) {
	end, size := at, 0
	for end < len(line) {
		_, width := base64Char(line[end:])
		if width > 0 {
			end += width
		} else if line[end] == '%' {
			// Each round of URL encoding adds "25" before the hex pair.
			i := end + 1
			for strings.HasPrefix(line[i:], "25") {
				i += 2
			}
			if i+2 > len(line) {
				break
			}
			esc := line[i : i+2]
			if !eqFold(esc, "2b") && !eqFold(esc, "2f") && !eqFold(esc, "3d") {
				break
			}
			end = i + 2
		} else {
			break
		}
		size++
	}
	// Short prefixes also occur in documentation.
	if size >= 100 {
		out = append(out, Finding{Start: at, End: end})
	}
	return out, end
}
