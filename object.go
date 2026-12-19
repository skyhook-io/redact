package redact

import "github.com/skyhook-io/redact/internal/engine"

// Object returns a deep copy of v with secrets replaced by [REDACTED]. Input
// and output never share maps or slices, and v is never modified.
//
// It accepts nil, string, bool, all Go integer and float types, json.Number,
// map[string]any, []any, map[string]string, []string and []map[string]any,
// keeping container types (a hidden number becomes the string [REDACTED]).
// Unsupported types, NaN or infinity, malformed json.Number values, and
// nesting deeper than 1,000 return nil and an error naming the path and type,
// never a value.
//
// Secrets are detected by field name, name/value or key/value sibling pairs,
// flag/value pairs in string lists, Kubernetes Secret and SecretList data,
// JSON objects or arrays embedded in strings, and Text on every other string.
func Object(v any) (any, error) { return engine.Object(v) }
