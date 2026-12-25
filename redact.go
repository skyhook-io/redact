// Package redact hides secrets, such as passwords, API keys and tokens, in logs,
// JSON, YAML and Kubernetes objects, before an AI agent, a ticket or a person
// gets to see them.
//
// Use [Text] for logs, command output and error messages, and [Object] for
// decoded JSON or YAML, where the structure tells what is a secret. Both replace
// a secret with [REDACTED] and keep the rest. They need no configuration, make
// no network calls, and can be used by several goroutines at once.
//
// A secret is found by its format (a GitHub token), by its name
// (DB_PASSWORD=…) or by its place (the data of a Kubernetes Secret). A random
// string with none of these is kept unless supplied to [Redactor.WithSecrets]. See
// https://github.com/skyhook-io/redact/blob/main/docs/limits.md.
package redact

import "github.com/skyhook-io/redact/internal/engine"

// Config adds to the built-in rules. A zero Config adds nothing.
type Config struct {
	// Fields lists exact field names (ASCII case insensitive).
	Fields []string `json:"fields,omitempty"`
	// Patterns maps a name to a Go regexp with a fixed prefix of at least
	// three ASCII bytes. The whole match on a single line is redacted.
	Patterns map[string]string `json:"patterns,omitempty"`
}

// Redactor holds compiled rules. It is safe for concurrent use.
// Its zero value uses the built-in rules.
type Redactor struct{ rules engine.Rules }

// New validates and compiles up to 50 custom fields and patterns.
// Later changes to c do not affect the result.
func New(c Config) (*Redactor, error) {
	rules, err := engine.Compile(engine.Config(c), false)
	if err != nil {
		return nil, err
	}
	return &Redactor{rules: rules}, nil
}

// NewWithIDs is like New, but identical redacted bytes get the same
// [REDACTED-0123456789abcdef] marker across calls and streams. Each call
// to NewWithIDs generates a fresh key. Use a separate redactor for each
// group of logs whose readers should be able to compare values.
// Text fragments of private keys keep the plain [REDACTED] marker.
func NewWithIDs(c Config) (*Redactor, error) {
	r, err := New(c)
	if err != nil {
		return nil, err
	}
	r.rules.IDs = engine.NewIDKey()
	return r, nil
}

// WithSecrets returns a new redactor that also masks exact, case-sensitive
// occurrences of values, preserving r's rules and ID key. It retains the
// values in memory. Each must be a single line of valid UTF-8, at least
// 3 bytes long, and must not conflict with a redaction marker. The limit is 100
// distinct values and 64 KiB. Object returns an error on a matching map key.
func (r *Redactor) WithSecrets(values ...string) (*Redactor, error) {
	rules, err := r.rules.WithSecrets(values...)
	if err != nil {
		return nil, err
	}
	return &Redactor{rules: rules}, nil
}

// Text is like Text with the configured rules.
func (r *Redactor) Text(s string) string { return r.rules.Text(s) }

// Contains reports whether r.Text would change s.
func (r *Redactor) Contains(s string) bool { return r.Text(s) != s }

// Object returns a redacted deep copy, as in Object.
func (r *Redactor) Object(v any) (any, error) { return r.rules.Object(v) }

// NewLines starts independent line-by-line redaction for one stream.
func (r *Redactor) NewLines() *Lines { return &Lines{lines: engine.Lines{Rules: r.rules}} }

// Text returns s with the secrets in it replaced by [REDACTED]. Each call is on
// its own: a private key is only found whole if all its lines are in s.
func Text(s string) string { return engine.Text(s) }

// Contains reports whether Text would change s. A string that is already
// redacted returns false.
func Contains(s string) bool { return Text(s) != s }

// Lines redacts a text one line at a time, for lines that arrive one by one or
// that have something else before each, such as a timestamp. It remembers the
// lines before, so it finds what [Text] finds in all of them together, such as
// a private key or a password on the line below its name. The exception is a
// Kubernetes Secret whose kind comes after its data.
//
// The zero value is ready. Use one for each text, and not from several
// goroutines at once.
type Lines struct{ lines engine.Lines }

// Next redacts one line. Pass it without the line break. For lines that
// a reader would remove from a multiline secret, Next returns [REDACTED]
// even with IDs enabled, keeping one output line per input line.
func (l *Lines) Next(line string) string { return l.lines.Next(line) }
