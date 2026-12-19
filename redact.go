// Package redact hides secrets in text and in JSON-style data, such as logs,
// configuration and Kubernetes objects, before an AI agent, a ticket or a
// person gets to see them.
package redact

import "github.com/skyhook-io/redact/internal/engine"

// Text returns s with the secrets in it replaced by [REDACTED]. Each call is on
// its own: a private key is only found whole if all its lines are in s.
func Text(s string) string { return engine.Text(s) }
