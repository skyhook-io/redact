package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"reflect"
	"strings"

	"github.com/skyhook-io/redact/internal/engine"
)

// runJSON redacts one JSON document. The output is indented if the input had
// line breaks in it, and compact if not. With explain it is one "path rule"
// line per finding instead. Nothing is written after an error.
func (cfg configuration) runJSON(in io.Reader, out io.Writer, mode outputMode) error {
	raw, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	return cfg.jsonRecord(raw, out, mode, 0)
}

// Each complete record can be written immediately. In check mode, keep
// validating after a match so an invalid record or a read error wins.
func (cfg configuration) runJSONLines(in io.Reader, out io.Writer, mode outputMode) error {
	r := bufio.NewReader(in)
	var result error
	for line := 1; ; line++ {
		raw, err := r.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return fmt.Errorf("line %d: %w", line, err)
		}
		if len(raw) != 0 {
			if e := cfg.jsonRecord(raw, out, mode, line); e == errWouldChange {
				result = e
			} else if e != nil {
				return fmt.Errorf("line %d: %s", line, strings.TrimPrefix(e.Error(), "redact: "))
			}
		}
		if err == io.EOF {
			return result
		}
	}
}

// A zero line number means a single document (--json).
func (cfg configuration) jsonRecord(raw []byte, out io.Writer, mode outputMode, line int) error {
	doc, err := engine.Decode(raw)
	if err != nil {
		if line > 0 {
			return err
		}
		return fmt.Errorf("%w; --json reads one JSON document, leave it out for any other text", err)
	}
	if mode == modeExplain {
		findings, err := cfg.rules.FindObject(doc)
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		for _, f := range findings {
			if line > 0 {
				fmt.Fprintf(&buf, "%d:", line)
			}
			fmt.Fprintf(&buf, "%s %s\n", f.Path, f.Rule)
		}
		_, err = out.Write(buf.Bytes())
		return err
	}

	redacted, err := cfg.rules.Object(doc)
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
	if line == 0 && bytes.ContainsAny(bytes.TrimSpace(raw), "\n\r") {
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
