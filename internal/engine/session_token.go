package engine

// AWS STS tokens vary in length. Recognize the origin_sec form even
// without a field name. Scan past JSON and URL escapes without a fixed
// token window, since a partly masked token would leave its tail visible.
// https://docs.aws.amazon.com/finspace/latest/userguide/interacting-with-kdb-clusters.html
func matchAWSSessionToken(line string, from, at int, out []Finding) ([]Finding, int) {
	end, size := at, 0
	for {
		run, next := scanBase64(line, end)
		end = next
		size += run.n
		if end+3 > len(line) || line[end] != '%' {
			break
		}
		next = end + 3
		esc := line[end+1 : next]
		if esc == "25" && next+2 <= len(line) {
			esc = line[next : next+2]
			next += 2
		}
		if !eqFold(esc, "2b") && !eqFold(esc, "2f") && !eqFold(esc, "3d") {
			break
		}
		end = next
		size++
	}
	// Short prefixes also occur in documentation.
	if size >= 100 {
		out = append(out, Finding{Start: at, End: end})
	}
	return out, end
}
