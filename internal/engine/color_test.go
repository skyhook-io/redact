package engine

import (
	"strings"
	"testing"
)

func TestColors(t *testing.T) {
	for in, want := range map[string]string{
		"\x1b[36mpassword=\x1b[0mhunter2xyz \x1b[36mport=\x1b[0m80":                   "\x1b[36mpassword=\x1b[0m[REDACTED] \x1b[36mport=\x1b[0m80",
		"\x1b[34mDB_PASSWORD\x1b[0m=hunter2xyz":                                       "\x1b[34mDB_PASSWORD\x1b[0m=[REDACTED]",
		"password=\x1b[32mhunter2xyz\x1b[0m ok":                                       "password=\x1b[32m[REDACTED]\x1b[0m ok",
		"\"password\": \x1b[32m\"hunter2xyz\"\x1b[0m":                                 "\"password\": \x1b[32m\"[REDACTED]\"\x1b[0m",
		"postgres://app:\x1b[1;32mhunter2xyz\x1b[0m@db/x":                             "postgres://app:\x1b[1;32m[REDACTED]\x1b[0m@db/x",
		"Authorization: Bearer \x1b[32mabcdef0123456789abcdef\x1b[0m":                 "Authorization: Bearer \x1b[32m[REDACTED]\x1b[0m",
		"password=hun\x1b[1mter2\x1b[0m":                                              "password=[REDACTED]\x1b[0m",
		`{"log":"\u001b[36mpassword=\u001b[0mhunter2xyz \u001b[36mport=\u001b[0m80"}`: `{"log":"\u001b[36mpassword=\u001b[0m[REDACTED] \u001b[36mport=\u001b[0m80"}`,
		`"\\u001b[36mpassword=\\u001b[0mhunter2xyz"`:                                  `"\\u001b[36mpassword=\\u001b[0m[REDACTED]"`,
		"\x1b[0Ksection password=hunter2xyz":                                          "\x1b[0Ksection password=[REDACTED]",
	} {
		if got := Text(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
	for _, same := range []string{"\x1b[32mINFO\x1b[0m[0001] ready", "\x1b[31merror:\x1b[0m token expired", `C:\x1b[0] is a path`, "\x1b[", `\u001b`, "\x1b[36mtokens=\x1b[0m1523"} {
		if got := Text(same); got != same {
			t.Errorf("%q became %q", same, got)
		}
	}
}

// Lines finds what Text finds, and returns a line for each line.
func TestLines(t *testing.T) {
	const body = "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfnygWyF8PbnGy0AHB7Mhg3l1Q8abcdABCDe"
	for name, text := range map[string]string{
		"key":           "start\n-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n" + body + "\nk3J9x8M2vQ==\n-----END RSA PRIVATE KEY-----\nready",
		"encrypted key": "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,9F8E7D6C5B4A3210FEDCBA9876543210\n\n" + body + "\nk3J9x8M2vQ==\n-----END RSA PRIVATE KEY-----\nready",
		"prefixed key":  "INFO -----BEGIN RSA PRIVATE KEY-----\nINFO " + body + "\nINFO k3J9x8M2vQ==\nINFO -----END RSA PRIVATE KEY-----\nready",
		"colored key":   "\x1b[32m-----BEGIN RSA PRIVATE KEY-----\x1b[0m\n\x1b[32m" + body + "\x1b[0m\n-----END RSA PRIVATE KEY-----\nready",
		"django":        "csrftoken\r\n\r\n\x1b[32mu'abcdef0123456789abcdef0123456789'\x1b[0m\r\nready",
		"label + PEM":   "password:\n-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----\nready",
		"Secret label":  "kind: Secret\nmetadata:\n  annotations:\n    note: Generated password:\ndata:\n  foo: aHVudGVyMnh5eg==\nready",
		"log label":     "\x1b[1mpassword\x1b[0m:\r\n\x1b[0m\r\n\x1b[32mhunter2\x1b[0m\r\nready",
		"next line":     "config:\n  password:\n    hunter2xyz\nready",
		"escaped block": "password: |\n  hunter2\\u0040db\n  hunter3xyz\nready",
		"block":         "password: |\n  hunter2xyz\n  hunter3xyz\nready",
		"list of names": "env:\n- name: DB_PASSWORD\n  value: hunter2xyz\n- name: PORT\n  value: \"80\"\nready",
		"Secret":        "kind: Secret\ndata:\n  foo: aHVudGVyMnh5eg==\nready",
		"nothing":       "a\n\nb: 1\nready",
	} {
		var l Lines
		var out []string
		for line := range strings.SplitSeq(text, "\n") {
			out = append(out, l.Next(line))
		}
		got := strings.Join(out, "\n")
		for _, secret := range []string{"hunter", body[:20], "k3J9x8", "aHVud", "9F8E7D", "abcdef0123456789"} {
			if strings.Contains(got, secret) {
				t.Errorf("%s: %q", name, got)
				break
			}
		}
		if len(out) != strings.Count(text, "\n")+1 || out[len(out)-1] != "ready" {
			t.Errorf("%s: lines changed: %q", name, got)
		}
	}
}

func TestZerosBetweenValues(t *testing.T) {
	for in, want := range map[string]string{
		"PATH=/bin\x00DB_PASSWORD=hunter2xyz\x00PORT=80\x00HOME=/root": "PATH=/bin\x00DB_PASSWORD=[REDACTED]\x00PORT=80\x00HOME=/root",
		`PATH=/bin\u0000DB_PASSWORD=hunter2xyz\u0000PORT=80`:           `PATH=/bin\u0000DB_PASSWORD=[REDACTED]\u0000PORT=80`,
	} {
		if got := Text(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}
