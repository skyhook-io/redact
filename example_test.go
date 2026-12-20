package redact_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/skyhook-io/redact"
)

func ExampleText() {
	fmt.Println(redact.Text("connecting to host=db.internal password=hunter2-prod"))
	// Output:
	// connecting to host=db.internal password=[REDACTED]
}

func ExampleObject() {
	doc := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": "db-creds"},
		"data":       map[string]any{"password": "aHVudGVyMg=="},
	}
	clean, err := redact.Object(doc)
	if err != nil {
		panic(err)
	}
	out, err := json.Marshal(clean)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(out))
	// Output:
	// {"apiVersion":"v1","data":{"password":"[REDACTED]"},"kind":"Secret","metadata":{"name":"db-creds"}}
}

// redactingWriter hides the secrets in what is written to w.
type redactingWriter struct{ w io.Writer }

func (r redactingWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(r.w, redact.Text(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Put Text in front of the output of a logger. The handlers of slog write each
// record at once, and so do most other loggers.
func ExampleText_logger() {
	logger := slog.New(slog.NewJSONHandler(redactingWriter{os.Stdout}, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{} // the same output each time
			}
			return a
		},
	}))
	logger.Error("connect failed", "user", "app", "password", "hunter2", "dsn", "postgres://app:hunter2@db/shop")
	// Output:
	// {"level":"ERROR","msg":"connect failed","user":"app","password":"[REDACTED]","dsn":"postgres://app:[REDACTED]@db/shop"}
}

// Lines that have a timestamp before them still belong together.
func ExampleLines() {
	var lines redact.Lines
	for _, line := range []string{
		"2026-01-02T03:04:05Z db:",
		"2026-01-02T03:04:05Z   password:",
		"2026-01-02T03:04:05Z     hunter2",
	} {
		timestamp, text, _ := strings.Cut(line, " ")
		fmt.Println(timestamp, lines.Next(text))
	}
	// Output:
	// 2026-01-02T03:04:05Z db:
	// 2026-01-02T03:04:05Z   password:
	// 2026-01-02T03:04:05Z     [REDACTED]
}
