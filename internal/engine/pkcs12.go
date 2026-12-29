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
	const headerSize = 32
	if len(line)-at < headerSize || !startsAt(line, at) || at > 0 && (line[at-1] == '+' || line[at-1] == '/') {
		return out, at + 1
	}
	var head [24]byte
	n, err := base64.StdEncoding.Decode(head[:], []byte(line[at:at+headerSize]))
	if err != nil || n != len(head) || head[0] != 0x30 || head[1] != 0x82 ||
		string(head[4:9]) != "\x02\x01\x03\x30\x82" ||
		string(head[11:23]) != "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01\xa0" {
		return out, at + 1
	}
	size := 4 + int(binary.BigEndian.Uint16(head[2:4]))
	inner := int(binary.BigEndian.Uint16(head[9:11]))
	if inner < 256 || inner+11 > size {
		return out, at + 1
	}
	run, end := scanBase64(line, at)
	body := strings.TrimRight(line[at:end], "=")
	padding := end - at - len(body)
	if strings.Contains(body, "=") || run.n-padding != base64.RawStdEncoding.EncodedLen(size) ||
		padding != 0 && run.n != base64.StdEncoding.EncodedLen(size) {
		return out, end
	}
	return append(out, Finding{Start: at, End: end}), end
}
