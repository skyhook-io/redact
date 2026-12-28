package engine

import (
	"encoding/base64"
	"strings"
	"testing"
)

// TestEncodedSecretVariants tests dynamically constructed base64-encoded JWTs
// and PEM blocks (standard, URL-safe, JSON-escaped, alternate header fields)
// without storing token-shaped literals in source.
func TestEncodedSecretVariants(t *testing.T) {
	makeJWT := func(hdrJSON string) string {
		enc := base64.RawURLEncoding.EncodeToString
		return enc([]byte(hdrJSON)) + "." +
			enc([]byte(`{"sub":"1234567890","iat":1766052000}`)) + "." +
			strings.Repeat("aB3dE6gH", 5) + "A12"
	}
	makePEM := func(kind string) string {
		body := strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5", 2)
		return "-----BEGIN " + kind + "-----\n" + body + "\n-----END " + kind + "-----\n"
	}

	hide := []struct {
		name string
		raw  string
		enc  *base64.Encoding
		esc  bool
	}{
		{"jwt-alg-std", makeJWT(`{"alg":"HS256","typ":"JWT"}`), base64.StdEncoding, false},
		{"jwt-typ-std", makeJWT(`{"typ":"JWT","alg":"RS256"}`), base64.StdEncoding, false},
		{"jwt-kid-url", makeJWT(`{"kid":"k1","alg":"ES256"}`), base64.RawURLEncoding, false},
		{"jwt-escaped-slash", makeJWT(`{"alg":"RS256","typ":"JWT"}`) + "?x=1", base64.StdEncoding, true},
		{"pem-rsa", makePEM("RSA PRIVATE KEY"), base64.StdEncoding, false},
		{"pem-ec", makePEM("EC PRIVATE KEY"), base64.StdEncoding, false},
		{"pem-openssh", makePEM("OPENSSH PRIVATE KEY"), base64.StdEncoding, false},
		{"pem-encrypted", makePEM("ENCRYPTED PRIVATE KEY"), base64.StdEncoding, false},
		{"pem-pgp", makePEM("PGP PRIVATE KEY BLOCK"), base64.StdEncoding, false},
		{"pem-url", makePEM("PRIVATE KEY"), base64.RawURLEncoding, false},
		{"pem-escaped-slash", strings.Replace(makePEM("PRIVATE KEY"), "\n", "\nNotes: ?\n", 1), base64.StdEncoding, true},
	}
	for _, tc := range hide {
		t.Run("hide/"+tc.name, func(t *testing.T) {
			b64 := tc.enc.EncodeToString([]byte(tc.raw))
			if tc.esc {
				escaped := strings.ReplaceAll(b64, "/", `\/`)
				if escaped == b64 {
					t.Fatalf("encoded input %q contains no '/' to escape", b64)
				}
				b64 = escaped
			}
			in := "data: " + b64 + " end"
			want := "data: " + Marker + " end"
			if got := Text(in); got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
			fs := Find(in)
			if len(fs) != 1 || fs[0].Rule != "encoded-secret" || fs[0].Start != 6 || fs[0].End != 6+len(b64) {
				t.Fatalf("unexpected findings: %+v", fs)
			}
		})
	}

	keep := []struct {
		name string
		raw  string
	}{
		{"pem-cert", makePEM("CERTIFICATE")},
		{"pem-pubkey", makePEM("PUBLIC KEY")},
		{"pem-csr", makePEM("CERTIFICATE REQUEST")},
		{"jwt-header-only", base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))},
		{"eyJ-prose", "eyJhbGciOi is not a valid JWT because it contains spaces and prose"},
	}
	for _, tc := range keep {
		t.Run("keep/"+tc.name, func(t *testing.T) {
			b64 := base64.StdEncoding.EncodeToString([]byte(tc.raw))
			in := "data: " + b64 + " end"
			if got := Text(in); got != in {
				t.Fatalf("changed %q to %q", in, got)
			}
		})
	}
}

// TestContextNoAllocs checks that near-misses for every context detector
// allocate nothing.
func TestContextNoAllocs(t *testing.T) {
	certB64 := base64.StdEncoding.EncodeToString([]byte("-----BEGIN CERTIFICATE-----\n" + strings.Repeat("AAAA", 16)))
	proseB64 := base64.StdEncoding.EncodeToString([]byte("eyJhbGciOi is prose, not a token at all and longer than sixty"))
	samples := []string{
		"Cookie: theme=dark; prefs=compact_view; consent=necessary",
		"Set-Cookie: sid=; Path=/; HttpOnly",
		"cookie policy: disabled cookieSecure=true Cookie name=theme",
		"curl -b cookies.txt -u $USER:$PASS https://api.example.com",
		"curl -u <user:password> https://api.example.com",
		"  -u 1000:1000 \\",
		"cert=" + certB64,
		"note=" + proseB64,
		"https://share.1password.com/s#incomplete https://send.bitwarden.eu/#id/short",
		"https://hooks.slack.com/services/[REDACTED]",
		"https://chat.googleapis.com/v1/spaces/AAAA1234567/messages",
		"https://example.com/verify?Signature=abcdef1234567890&sig=abcdef1234567890",
		"https://bucket.s3.amazonaws.com/key?X-Amz-Signature=[REDACTED]",
		"postgres%3A%2F%2Fuser%3A%24%7BPASSWORD%7D%40db.internal%3A5432",
		"docker-pullable%3A%2F%2Fnginx%3Alatest%40sha256%3A0123456789abcdef0123456789abcdef",
		"Private-Lines: 4 and Private-MAC: <mac>",
	}
	for _, s := range samples {
		if n := testing.AllocsPerRun(50, func() {
			if Text(s) != s {
				t.Errorf("%q changed to %q", s, Text(s))
			}
		}); n != 0 {
			t.Errorf("%q: %v allocations", s, n)
		}
	}
}

func TestShareLinkObject(t *testing.T) {
	const prefix = "https://vault.bitwarden.eu/#/send/abc/"
	key := strings.Repeat("Ab_2", 6)
	got, err := Object(map[string]any{"message": prefix + key})
	if err != nil || got.(map[string]any)["message"] != prefix+Marker {
		t.Fatalf("Object: %v, %v", got, err)
	}
}

func TestCompoundFields(t *testing.T) {
	value := strings.Repeat("xA8n", 6)
	for _, sep := range []string{"\x00", `\&`, `\;`, `\|`} {
		in := "SESSION_COOKIE=" + value + sep + "PATH=/bin"
		if got := Text(in); got != strings.Replace(in, value, Marker, 1) {
			t.Errorf("separator %q: %q", sep, got)
		}
	}
	for _, key := range []string{"vendortoken", "accounttoken", "developertoken", "sessionCookie", "CSRF_COOKIE", "vendor.cookie", "NEXT_AUTH_SESSION_COOKIE", "INPUT_SESSION_COOKIE", "example.com/vendortoken"} {
		for _, v := range []string{value, strings.Repeat("xA8n", 64) + "=="} {
			in := `{"` + key + `":"` + v + `","n":42}`
			if got := Text(in); got != strings.Replace(in, v, Marker, 1) {
				t.Errorf("%s (%d): %s", key, len(v), got)
			}
			out, err := Object(map[string]any{key: v})
			if err != nil || out.(map[string]any)[key] != Marker {
				t.Errorf("%s (%d): %v %v", key, len(v), out, err)
			}
		}
	}
	for _, key := range strings.Fields("checksum/vendortoken awsnexttoken paginationtoken deltatoken resumetoken plaidpublictoken nexttoken pagetoken nextpagetoken continuationtoken nextcontinuationtoken synctoken nextsynctoken cursortoken cancellationtoken publictoken publishabletoken aws.nexttoken nextPageToken tokenSecretRef hasToken token_file themeCookie Set-Cookie") {
		in := key + "=" + value
		if Text(in) != in {
			t.Errorf("changed %s", key)
		}
		out, err := Object(map[string]string{key: value})
		if err != nil || out.(map[string]string)[key] != value {
			t.Errorf("changed object %s", key)
		}
	}
}

func TestQueryCodeObject(t *testing.T) {
	code := strings.Repeat("aG8y", 8)
	obj := map[string]any{"url": "/cb?code=" + code + "&state=keep", "code": code}
	got, err := Object(obj)
	if err != nil {
		t.Fatal(err)
	}
	m := got.(map[string]any)
	if m["url"] != "/cb?code="+Marker+"&state=keep" || m["code"] != code {
		t.Errorf("got %v", m)
	}
}

func TestDjangoRowScope(t *testing.T) {
	const value = "'abcdef0123456789abcdef0123456789'"
	var a, b Lines
	a.Next("sessionid")
	if got := b.Next(value); got != value {
		t.Fatalf("another stream changed to %q", got)
	}
	if got := a.Next(value); got != "'[REDACTED]'" {
		t.Fatalf("session key remained visible: %q", got)
	}
	if got := a.Next(value); got != value {
		t.Fatalf("row persisted into the next line: %q", got)
	}
	a.Next("csrftoken")
	if got := a.Next("password=ab12xy34"); got != "password=[REDACTED]" {
		t.Fatalf("other detector did not run: %q", got)
	}
}
