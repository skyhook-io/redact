package engine

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

func TestPKCS12Header(t *testing.T) {
	for _, n := range []int{1024, 1025, 1026, 16388, 32772, 49156, 65539} {
		der := make([]byte, n)
		for i := 30; i < n; i++ {
			der[i] = byte(i)
		}
		copy(der, "\x30\x82\x00\x00\x02\x01\x03\x30\x82\x00\x00\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01\xa0\x82")
		binary.BigEndian.PutUint16(der[2:], uint16(n-4))
		binary.BigEndian.PutUint16(der[9:], uint16(n-11))
		binary.BigEndian.PutUint16(der[24:], uint16(n-26))
		der[26], der[27] = 4, 0x82
		binary.BigEndian.PutUint16(der[28:], uint16(n-30))
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
			check := func(wantMasked bool) {
				t.Helper()
				s := enc.EncodeToString(der)
				want := s
				if wantMasked {
					want = Marker
				}
				if Text(s) != want {
					t.Fatalf("size %d, want masked %v", n, wantMasked)
				}
			}
			check(true)
			escaped := strings.ReplaceAll(enc.EncodeToString(der), "/", `\/`)
			if Text(escaped) != Marker {
				t.Fatalf("missed JSON escaping at size %d", n)
			}
			unicode := strings.NewReplacer("/", `\u002F`, "+", `\u002b`, "=", `\u003d`, "M", `\u004d`)
			raw := enc.EncodeToString(der)
			if Text(unicode.Replace(raw)) != Marker {
				t.Fatalf("missed Unicode escapes at size %d", n)
			}
			for _, pos := range []int{2, 6, 9, 21, 22, 24, 26, 28} {
				der[pos] ^= 1
				check(false)
				der[pos] ^= 1
			}
		}
	}
}
