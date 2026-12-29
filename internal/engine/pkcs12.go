package engine

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
)

// A PFX is a DER sequence containing version 3 and a ContentInfo.
// Check the PKCS#7 data OID and lengths without decoding the whole file.
// This common form uses two length bytes for both sequences (RFC 7292 §4).
func matchPKCS12(line string, from, at int, out []Finding) ([]Finding, int) {
	// The version anchor is six Base64 characters in. The leading
	// characters depend on the size, and JSON can escape characters.
	start := at
	for range 6 {
		if start <= from {
			return out, at + 1
		}
		if start-from >= 6 && strings.HasPrefix(line[start-6:start], `\u00`) {
			start -= 6
			continue
		}
		start--
		if line[start] == '/' && start > from && line[start-1] == '\\' {
			start--
		}
	}
	if !startsAt(line, start) || start > 0 && (line[start-1] == '+' || line[start-1] == '/') {
		return out, at + 1
	}
	var encoded [40]byte
	pos := start
	for i := range encoded {
		c, width := base64Char(line[pos:])
		if width == 0 {
			return out, at + 1
		}
		encoded[i] = c
		pos += width
	}
	var head [30]byte
	n, err := base64.StdEncoding.Decode(head[:], encoded[:])
	if err != nil || n != len(head) || head[0] != 0x30 || head[1] != 0x82 ||
		string(head[4:9]) != "\x02\x01\x03\x30\x82" ||
		string(head[11:24]) != "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01\xa0\x82" {
		return out, at + 1
	}
	size := 4 + int(binary.BigEndian.Uint16(head[2:4]))
	inner := int(binary.BigEndian.Uint16(head[9:11]))
	// ContentInfo contains the OID and a tagged OCTET STRING.
	tagged := int(binary.BigEndian.Uint16(head[24:26]))
	octets := int(binary.BigEndian.Uint16(head[28:30]))
	if inner+11 > size || tagged+15 != inner || string(head[26:28]) != "\x04\x82" || octets < 256 || octets+4 != tagged {
		return out, at + 1
	}
	end, body, padding := pos, len(encoded), 0
	for end < len(line) {
		c, width := base64Char(line[end:])
		if width == 0 {
			break
		}
		if c == '=' {
			padding++
		} else if padding > 0 {
			return out, end
		} else {
			body++
		}
		end += width
	}
	if body != base64.RawStdEncoding.EncodedLen(size) || padding != 0 && body+padding != base64.StdEncoding.EncodedLen(size) {
		return out, end
	}
	return append(out, Finding{Start: start, End: end}), end
}

// base64Char reads a single Base64 character, including JSON escapes, and
// reports its width in the original text. Only used after a format anchor.
func base64Char(s string) (byte, int) {
	if len(s) == 0 {
		return 0, 0
	}
	c, width := s[0], 1
	if c == '\\' {
		if strings.HasPrefix(s, `\/`) {
			return '/', 2
		}
		var b [1]byte
		if len(s) < 6 || !strings.HasPrefix(s, `\u00`) {
			return 0, 0
		}
		if _, err := hex.Decode(b[:], []byte(s[4:6])); err != nil {
			return 0, 0
		}
		c, width = b[0], 6
	}
	if isAlnum(c) || c == '+' || c == '/' || c == '=' {
		return c, width
	}
	return 0, 0
}
