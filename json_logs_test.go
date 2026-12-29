package redact_test

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/skyhook-io/redact"
)

func TestJSONLog(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"redis_command_simple", `{"tag": "<a>", "command": ["redis-cli", "-a", "demoRedis99"], "ok": true}`, `{"tag": "<a>", "command": ["redis-cli", "-a", "[REDACTED]"], "ok": true}`},
		{"redis_split_command_args", `{"command":["redis-cli"],"args":["-a","demoRedis99"]}`, `{"command":["redis-cli"],"args":["-a","[REDACTED]"]}`},
		{"redis_split_args_command", `{"args":["-a","demoRedis99"],"command":["redis-cli"]}`, `{"args":["-a","[REDACTED]"],"command":["redis-cli"]}`},
		{"docker_args_simple", `{"args":["docker","login","-u","ci","-p","demoDock99"]}`, `{"args":["docker","login","-u","ci","-p","[REDACTED]"]}`},
		{"docker_split_command_args", `{"command":["docker","login"],"args":["-p","demoDock99"]}`, `{"command":["docker","login"],"args":["-p","[REDACTED]"]}`},
		{"docker_split_args_command", `{"args":["-p","demoDock99","reg.local"],"command":["docker","login"]}`, `{"args":["-p","[REDACTED]","reg.local"],"command":["docker","login"]}`},
		{"reversed_db_password_simple", `{"value": "demoDbPass99", "name": "DB_PASSWORD", "note": "keep <me>"}`, `{"value": "[REDACTED]", "name": "DB_PASSWORD", "note": "keep <me>"}`},
		{"reversed_db_password_list", `{"env":[{"value":"demoDbPass99","name":"DB_PASSWORD"},{"value":"info","name":"LOG_LEVEL"}]}`, `{"env":[{"value":"[REDACTED]","name":"DB_PASSWORD"},{"value":"info","name":"LOG_LEVEL"}]}`},
		{"prefixed_line", `2026-01-02T03:04:05Z INFO {"command":["docker","login"],"args":["-p","demoDock99"]}`, `2026-01-02T03:04:05Z INFO {"command":["docker","login"],"args":["-p","[REDACTED]"]}`},
		{"bom_line", "\xef\xbb\xbf{\"value\":\"demoDbPass99\",\"name\":\"DB_PASSWORD\"}", "\xef\xbb\xbf{\"value\":\"[REDACTED]\",\"name\":\"DB_PASSWORD\"}"},
		{"ansi_line", "\x1b[32mINFO\x1b[0m {\"value\":\x1b[33m\"demoDbPass99\"\x1b[0m,\"name\":\"DB_PASSWORD\"}", "\x1b[32mINFO\x1b[0m {\"value\":\x1b[33m\"[REDACTED]\"\x1b[0m,\"name\":\"DB_PASSWORD\"}"},
		{"benign_command_args", `{"command":["echo"],"args":["-a","demoVal99","-p","otherVal99"]}`, ""},
		{"benign_reversed_pair", `{"value":"demoVal99","name":"LOG_LEVEL"}`, ""},
		{"benign_cross_object", `{"env":[{"value":"demoVal99"},{"name":"DB_PASSWORD"}]}`, ""},
		{"benign_bom_ansi_prefixed", "\xef\xbb\xbf\x1b[32mINFO\x1b[0m {\"msg\":\"ready\",\"args\":[\"--port\",\"6379\"]}", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			if want == "" {
				want = tc.in
			}
			changed := tc.in != want
			if got := redact.Text(tc.in); got != want {
				t.Errorf("Text:\n got %q\nwant %q", got, want)
			}
			if got := redact.Contains(tc.in); got != changed {
				t.Errorf("Contains = %v, want %v", got, changed)
			}
			if redact.Contains(want) {
				t.Errorf("Contains(want) = true, want false")
			}
			var lines redact.Lines
			if got := lines.Next(tc.in); got != want {
				t.Errorf("Lines:\n got %q\nwant %q", got, want)
			}
			got, err := io.ReadAll(redact.NewReader(iotest.OneByteReader(strings.NewReader(tc.in))))
			if err != nil || string(got) != want {
				t.Errorf("NewReader = %q, %v; want %q", got, err, want)
			}
			var dst bytes.Buffer
			w := redact.NewWriter(&dst)
			inLine := tc.in + "\n"
			for i := 0; i < len(inLine); i += 7 {
				chunk := inLine[i:min(i+7, len(inLine))]
				if n, err := io.WriteString(w, chunk); err != nil || n != len(chunk) {
					t.Fatalf("Write(%q) = %d, %v", chunk, n, err)
				}
			}
			if err := w.Close(); err != nil || dst.String() != want+"\n" {
				t.Errorf("NewWriter = %q, %v; want %q", dst.String(), err, want+"\n")
			}
		})
	}
}
