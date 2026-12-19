package engine

import (
	"strings"
	"testing"
)

func TestHarmless(t *testing.T) {
	yes := []string{
		"",
		"   ",
		Marker,
		"true", "false", "TRUE", "False", "yes", "no", "on", "off",
		"null", "nil", "none", "undefined", "empty", "n/a",
		"expired", "invalid", "missing", "required", "unset", "revoked",
		"disabled", "enabled", "unknown", "denied", "redacted", "rejected",
		"malformed", "failed", "incorrect", "wrong", "must", "is", "the",
		"not", "for", "and", "or",
		"${DB_PASSWORD}", "${VAR:-default}", "$(cat /run/secrets/pw)",
		"{{ .Values.password }}", "{{.Secret}}",
		"%s", "%v", "%+v", "%#v", "%q", "%d", "%.8s", "%(password)s",
		"<password>", "<YOUR_API_KEY>", "<your-token>", "<redacted>",
		"$DB_PASSWORD", "$PASSWORD", "$API_KEY_1",
		"*", "****", "xxx", "XXXX", "...", "••••••", "***xxx",
		"DB_PASSWORD", "AWS_SECRET_ACCESS_KEY", "API_KEY_PROD",
		"/etc/ssl/private.key", "/var/run/secrets/kubernetes.io/serviceaccount/token",
		"/etc/passwd", "/secret.pem", "/.env",
		"./secret.key", "./certs/tls", "../secrets/token", "../config.env",
		"~/.ssh/id_rsa", "~/key.pem",
		`C:\certs\server.pem`, `C:\app\secrets\token`, `C:\\certs\\server.pem`, `D:/secrets/db`,
		"server.key", "certs/tls.pem", "tls.crt", "credentials.json",
		"config/app.yaml", "app.yml", "secret.txt", ".env", "prod.env",
		"keystore.p12", "truststore.jks",
	}
	for _, v := range yes {
		if !harmless(v) {
			t.Errorf("harmless(%q) = false, want true", v)
		}
	}

	no := []string{
		"x",
		"X",
		"xx",
		"hunter2",
		"s3cr3t!",
		"p@ss;word1",
		"12345",
		"0",
		"secret",
		"password",
		"changeme",
		Marker + "hunter2",
		"${DB_PASSWORD}hunter2",
		"${A}real${B}",
		"$(a)real$(b)",
		"{{a}}real{{b}}",
		"$p@ssword",
		"$123abc",
		"<P@ssw0rd!>",
		"<Ab3xK9mZ2q>",
		"SUPERSECRET",
		"_SECRET_",
		"Hunter_2",
		"/hunter2",
		"/secret",
		`C:\hunter2`,
		`C:\\hunter2`,
		"//not/a/path",
		"/aB3cD4eF5/gH6iJ7kL8+mN9oP0==",
		"/AbCdEf12/GhIjKl34",
		"/AbCdEf/GhIjKl",
		"https://user:pass@host/file.json",
		"not a path.pem",
	}
	for _, v := range no {
		if harmless(v) {
			t.Errorf("harmless(%q) = true, want false", v)
		}
	}
}

func TestHarmlessDoesNotAllocate(t *testing.T) {
	samples := []string{
		"expired",
		"${DB_PASSWORD}",
		"/var/run/secrets/token",
		"/AbCdEf12/GhIjKl34",
		"DB_PASSWORD",
		"hunter2",
		"••••••",
	}
	n := testing.AllocsPerRun(100, func() {
		for _, s := range samples {
			_ = harmless(s)
		}
	})
	if n != 0 {
		t.Errorf("harmless allocated %v times", n)
	}
}

func TestShellDefault(t *testing.T) {
	for in, want := range map[string]string{
		"${A:-b}":          "b",
		"${A-b}":           "b",
		"${A:=b}":          "b",
		"${A:-${B:-c}}":    "c",
		"${A:-${B}}":       "${B}",
		"${A:-}":           "",
		"${A}":             "",
		"${A:-b} ${C:-d}":  "",
		"${}":              "",
		"$A":               "",
		"${A:-${B:-${C:-}": "${B:-${C:-",
	} {
		if i, j := shellDefault(in); in[i:j] != want {
			t.Errorf("shellDefault(%q) = %q, want %q", in, in[i:j], want)
		}
	}
	deep := strings.Repeat("${A:-", 1<<15) + "b" + strings.Repeat("}", 1<<15)
	if i, j := shellDefault(deep); deep[i:j] != "b" {
		t.Errorf("deep default not found")
	}
}
