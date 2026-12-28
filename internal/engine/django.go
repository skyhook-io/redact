package engine

// Django's debug tables often survive a copy as a label and a quoted
// Python value, either separated by a pipe or on successive lines.
func matchDjangoRow(line string, from, at int, out []Finding) ([]Finding, int) {
	if at > maxHarmlessLen || djangoColumn(line) != at {
		return out, len(line)
	}
	end := at
	for end < len(line) && isAlpha(line[end]) {
		end++
	}
	kind := opensCSRF
	if eqFold(line[at:end], "sessionid") {
		kind = opensSession
	} else if !eqFold(line[at:end], "csrftoken") && !eqFold(line[at:end], "csrfmiddlewaretoken") {
		return out, len(line)
	}
	i := skipHSpace(line, end)
	if i == len(line) {
		return append(out, Finding{Start: at, End: at, opens: kind}), len(line)
	}
	if line[i] == '|' {
		if f := djangoValue(line, skipHSpace(line, i+1), kind); f.Start < f.End {
			out = append(out, f)
		}
	}
	return out, len(line)
}

// Allow a Markdown block quote around the table.
func djangoColumn(line string) int {
	i := skipHSpace(line, 0)
	if i < len(line) && line[i] == '>' {
		i = skipHSpace(line, i+1)
	}
	return i
}

func djangoValue(line string, i int, kind opens) Finding {
	if i < len(line) && (line[i] == 'u' || line[i] == 'b' || line[i] == 'U' || line[i] == 'B') {
		i++
	}
	if i >= len(line) || line[i] != '\'' && line[i] != '"' {
		return Finding{}
	}
	start := i + 1
	end := start
	for end < len(line) && end-start < 64 && isAlnum(line[end]) && (kind != opensSession || !isUpper(line[end])) {
		end++
	}
	if end >= len(line) || line[end] != line[i] || end-start != 32 && !(kind == opensCSRF && end-start == 64) {
		return Finding{}
	}
	return Finding{Rule: "django-debug", Start: start, End: end}
}
