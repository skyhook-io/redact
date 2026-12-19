package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

const maxDepth = 1000

// Decode parses one JSON value and keeps numbers as they are written. Unlike
// encoding/json it refuses repeated keys, of which a map can hold only one, and
// its errors never quote the input.
func Decode(b []byte) (any, error) { return decodeAt(b, 0) }

// decodeAt is Decode for a value that is already baseDepth levels deep.
func decodeAt(b []byte, baseDepth int) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	v, err := decodeValue(dec, baseDepth)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, errors.New("redact: trailing data after JSON value")
		}
		return nil, errors.New("redact: invalid JSON")
	}
	return v, nil
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("redact: unexpected end of JSON")
		}
		return nil, errors.New("redact: invalid JSON")
	}
	return decodeToken(dec, tok, depth)
}

func decodeToken(dec *json.Decoder, tok json.Token, depth int) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			if depth >= maxDepth {
				return nil, errors.New("redact: JSON nesting exceeds limit")
			}
			m := make(map[string]any)
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return nil, errors.New("redact: invalid JSON")
				}
				k, ok := ktok.(string)
				if !ok {
					return nil, errors.New("redact: invalid JSON")
				}
				if _, dup := m[k]; dup {
					return nil, errors.New("redact: duplicate key in JSON object")
				}
				v, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				m[k] = v
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return nil, errors.New("redact: invalid JSON")
			}
			return m, nil
		case '[':
			if depth >= maxDepth {
				return nil, errors.New("redact: JSON nesting exceeds limit")
			}
			s := make([]any, 0)
			for dec.More() {
				v, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				s = append(s, v)
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return nil, errors.New("redact: invalid JSON")
			}
			return s, nil
		default:
			return nil, errors.New("redact: invalid JSON")
		}
	case nil, bool, string, json.Number:
		return t, nil
	default:
		return nil, errors.New("redact: invalid JSON")
	}
}

// Encode marshals v to JSON without HTML escaping. When indent is non-empty,
// each nesting level is indented by indent.
func Encode(v any, indent string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if indent != "" {
		enc.SetIndent("", indent)
	}
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
