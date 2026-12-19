package engine

// isWord reports whether c is part of a word: an ASCII letter or digit or '_'.
func isWord(c byte) bool { return isAlnum(c) || c == '_' }

// maxPrefix is how far back startsAt looks for what the text before a token
// is: longer than any escape sequence.
const maxPrefix = 24

// startsAt reports whether a token may start at line[at:], which it may not in
// the middle of a word. What encodes a character before it is not part of its
// word: the n of a JSON \n, the 3D of %3D, the m that ends a terminal color.
// Conversely, the n of \npm_… belongs to the line break.
func startsAt(line string, at int) bool {
	i := at
	for i > 0 && at-i < maxPrefix && isWord(line[i-1]) {
		i--
	}
	return skipEscape(line, i, len(line)) == at
}

// skipEscape returns where the word that seems to start at i really does,
// after the rest of an escape sequence begun before it.
func skipEscape(line string, i, end int) int {
	if i == 0 || i >= end {
		return i
	}
	switch line[i-1] {
	case '\\':
		if backslashes(line, i)%2 == 0 {
			return i
		}
		switch line[i] {
		case 'b', 'f', 'n', 'r', 't':
			return i + 1
		case 'u':
			if i+5 <= end && isHex(line[i+1:i+5]) {
				i += 5
				// \u001b[31m
				if eqFold(line[i-4:i], "001b") {
					return skipColor(line, i, end)
				}
			}
		case 'x':
			if i+3 <= end && isHex(line[i+1:i+3]) {
				return i + 3
			}
		}
	case '%':
		if i+2 <= end && isHex(line[i:i+2]) {
			return i + 2
		}
	case '[', ';':
		// ESC [ 0 ; 3 1 m
		j := i
		for j > 0 && (isDigit(line[j-1]) || line[j-1] == ';') {
			j--
		}
		if j == 0 || line[j-1] != '[' {
			return i
		}
		j--
		if j > 0 && line[j-1] == '\x1b' || j >= 4 && (eqFold(line[j-4:j], `\x1b`) || eqFold(line[j-4:j], `\033`)) ||
			j >= 6 && eqFold(line[j-6:j], `\u001b`) {
			return max(i, skipColor(line, j, end))
		}
	}
	return i
}

// skipColor returns the end of the color sequence [0;31m at i, or i.
func skipColor(line string, i, end int) int {
	if i >= end || line[i] != '[' {
		return i
	}
	j := i + 1
	for j < end && (isDigit(line[j]) || line[j] == ';') {
		j++
	}
	if j < end && line[j] == 'm' {
		return j + 1
	}
	return i
}

// backslashes returns the number of backslashes right before i.
func backslashes(line string, i int) int {
	n := 0
	for n < i && line[i-1-n] == '\\' {
		n++
	}
	return n
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := lowerASCII(s[i]); !isDigit(c) && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
