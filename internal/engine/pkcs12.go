package engine

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
)

// A PFX is a DER sequence containing version 3 and a ContentInfo.
// Check the PKCS#7 data OID and lengths without decoding the whole file.
// This common form uses two length bytes for both sequences (RFC 7292 §4).
func matchPKCS12(line string, from, at int, out []Finding) ([]Finding, int) {
	// The version anchor is six Base64 characters in. The leading
	// characters depend on the size, and JSON can escape a slash.
	start := at
	for range 6 {
		if start <= from {
			return out, at + 1
		}
		start--
		if line[start] == '/' && start > from && line[start-1] == '\\' {
			start--
		}
	}
	if !strings.HasPrefix(line[start:], "MI") || !startsAt(line, start) || start > 0 && (line[start-1] == '+' || line[start-1] == '/') {
		return out, at + 1
	}
	var encoded [40]byte
	pos := start
	for i := range encoded {
		if pos >= len(line) {
			return out, at + 1
		}
		if strings.HasPrefix(line[pos:], `\/`) {
			pos++
		}
		encoded[i] = line[pos]
		pos++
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
	run, end := scanBase64(line, start)
	body := strings.TrimRight(line[start:end], "=")
	padding := end - start - len(body)
	if strings.Contains(body, "=") || run.n-padding != base64.RawStdEncoding.EncodedLen(size) ||
		padding != 0 && run.n != base64.StdEncoding.EncodedLen(size) {
		return out, end
	}
	return append(out, Finding{Start: start, End: end}), end
}
