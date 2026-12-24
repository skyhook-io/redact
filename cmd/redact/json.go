package main

import (
	"bytes"
	"fmt"
	"io"
	"reflect"

	"github.com/skyhook-io/redact/internal/engine"
)

// runJSON redacts one JSON document. The output is indented if the input had
// line breaks in it, and compact if not. With explain it is one "path rule"
// line per finding instead. Nothing is written after an error.
func runJSON(in io.Reader, out io.Writer, mode outputMode) error {
	raw, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	doc, err := engine.Decode(raw)
	if err != nil {
		return fmt.Errorf("%w; --json reads one JSON document, leave it out for any other text", err)
	}
	if mode == modeExplain {
		findings, err := engine.FindObject(doc)
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		for _, f := range findings {
			fmt.Fprintf(&buf, "%s %s\n", f.Path, f.Rule)
		}
		_, err = out.Write(buf.Bytes())
		return err
	}

	redacted, err := engine.Object(doc)
	if err != nil {
		return err
	}
	if mode == modeCheck {
		// Compare values so formatting and object key order do not count.
		if !reflect.DeepEqual(redacted, doc) {
			return errWouldChange
		}
		return nil
	}
	indent := ""
	if bytes.ContainsAny(bytes.TrimSpace(raw), "\n\r") {
		indent = "  "
	}
	encoded, err := engine.Encode(redacted, indent)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	_, err = out.Write(encoded)
	return err
}
