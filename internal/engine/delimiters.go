package engine

import "strings"

// Scan a second view only on affected lines. The original scan still owns
// multiline state and sees literal patterns that decoding could destroy.
func (x *index) findEscaped(text string, known *secrets, out []Finding) []Finding {
	offset := 0
	for line := range strings.Lines(text) {
		plain, cuts := decodeDelimiters(line)
		if cuts != nil {
			base := len(out)
			out = x.findPlain(plain, &block{}, out)
			if known != nil {
				out = known.find(plain, out, false)
			}
			added := out[base:]
			out = out[:base]
			var password Finding
			for _, f := range added {
				// In app:pass\u003dword@host, pass=word is part of the
				// password. A nested assignment would also mask @host.
				if f.Rule == "url-password" {
					password = f
				} else if f.Rule == "named-value" && f.Start >= password.Start && f.Start < password.End {
					continue
				}
				f.Start = offset + originalOffset(cuts, f.Start)
				f.End = offset + originalOffset(cuts, f.End)
				out = append(out, f)
			}
		}
		offset += len(line)
	}
	return out
}

// decodeDelimiters recognizes one layer of Unicode escapes. Leave quotes,
// backslashes and line breaks alone. The URL detector already handles \/;
// only collapse it in a mixed pair like \/\u002f.
func decodeDelimiters(s string) (string, []cut) {
	var out strings.Builder
	var cuts []cut
	last := 0
	write := func(start, end int, c byte) {
		if last == 0 {
			out.Grow(len(s))
		}
		out.WriteString(s[last:start])
		out.WriteByte(c)
		// Both ends of a match include the extra bytes once they
		// cross the boundary immediately after this character.
		cuts = append(cuts, cut{out.Len(), end - out.Len()})
		last = end
	}
	for i := 0; i < len(s); {
		next := strings.Index(s[i:], `\u00`)
		if next < 0 {
			break
		}
		start := i + next
		i = start + 4
		if i+2 > len(s) || backslashes(s, start+1)%2 == 0 {
			continue
		}
		switch s[i : i+2] {
		case "40":
			write(start, i+2, '@')
		case "3a", "3A":
			write(start, i+2, ':')
		case "3d", "3D":
			write(start, i+2, '=')
		case "2f", "2F":
			if start >= last+2 && strings.HasSuffix(s[:start], `\/`) && backslashes(s, start-1)%2 == 1 {
				write(start-2, start, '/')
			}
			write(start, i+2, '/')
			if strings.HasPrefix(s[last:], `\/`) {
				write(last, last+2, '/')
			}
		default:
			continue
		}
		i = last
	}
	if last == 0 {
		return s, nil
	}
	out.WriteString(s[last:])
	return out.String(), cuts
}
