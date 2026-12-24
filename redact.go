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
// string with none of these is kept, as it looks the same as a request id. See
// https://github.com/skyhook-io/redact/blob/main/docs/limits.md.
package redact

import "github.com/skyhook-io/redact/internal/engine"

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

// Next returns the next line with the secrets in it replaced by [REDACTED].
// Pass a line without its line break. There is always one line for each.
func (l *Lines) Next(line string) string { return l.lines.Next(line) }
