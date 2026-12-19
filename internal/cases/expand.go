package cases

import (
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"math/rand/v2"
	"regexp"
	"strconv"
	"strings"
)

const (
	lower  = "abcdefghijklmnopqrstuvwxyz"
	upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits = "0123456789"
	alnum  = digits + upper + lower
)

var charsets = map[string]string{
	"alnum":  alnum,
	"alpha":  upper + lower,
	"lower":  lower + digits,
	"upper":  upper + digits,
	"digits": digits,
	"hex":    digits + "abcdef",
	"base32": upper + "234567",
	"base64": alnum + "+/",
	"url64":  alnum + "-_",
}

var placeholder = regexp.MustCompile(`\{\{([a-z0-9]+)(?: ([0-9]+))?\}\}`)

// Expand replaces the placeholders in s:
//
//	{{alnum 20}}   20 random characters; also alpha, lower, upper, digits, hex,
//	               base32, base64 and url64 (base64url)
//	{{github 36}}  letters and digits ending in the checksum GitHub and npm use
//	{{jwt}}        a JSON Web Token with a readable header and payload
//	{{esc}} {{cr}} {{tab}}  the control characters
//
// Values depend on seed and position only. {{ alone, as in a template, is
// left as it is.
func Expand(s, seed string) (string, error) {
	var err error
	n := 0
	out := placeholder.ReplaceAllStringFunc(s, func(m string) string {
		n++
		g := placeholder.FindStringSubmatch(m)
		size, _ := strconv.Atoi(g[2])
		r := newRand(fmt.Sprintf("%s#%d", seed, n))
		switch g[1] {
		case "esc":
			return "\x1b"
		case "cr":
			return "\r"
		case "tab":
			return "\t"
		case "jwt":
			return jwt(r)
		case "github":
			if size < 7 {
				err = fmt.Errorf("%s: too short for a checksum", m)
				return m
			}
			v := pick(r, alnum, size-6)
			return v + checksum(v)
		}
		set, ok := charsets[g[1]]
		if !ok || size == 0 {
			err = fmt.Errorf("unknown placeholder %s", m)
			return m
		}
		return pick(r, set, size)
	})
	return out, err
}

func newRand(seed string) *rand.Rand {
	h := fnv.New64a()
	h.Write([]byte(seed))
	return rand.New(rand.NewPCG(h.Sum64(), 1))
}

// pick returns n characters of set that mix letters and digits when set has
// both, so that no value is taken for a word or a number by chance.
func pick(r *rand.Rand, set string, n int) string {
	for {
		b := make([]byte, n)
		for i := range b {
			b[i] = set[r.IntN(len(set))]
		}
		s := string(b)
		if n < 4 || !strings.ContainsAny(set, digits) || !strings.ContainsAny(set, lower+upper) ||
			strings.ContainsAny(s, digits) && strings.ContainsAny(s, lower+upper) {
			return s
		}
	}
}

// checksum is the CRC-32 of v as six base-62 digits.
func checksum(v string) string {
	c := crc32.ChecksumIEEE([]byte(v))
	var b [6]byte
	for i := len(b) - 1; i >= 0; i-- {
		b[i] = alnum[c%62]
		c /= 62
	}
	return string(b[:])
}

func jwt(r *rand.Rand) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc([]byte(`{"sub":"`+pick(r, digits, 10)+`","name":"demo","iat":1766052000}`)) + "." +
		pick(r, alnum+"-_", 42) + pick(r, "AEIMQUYcgkosw048", 1)
}
