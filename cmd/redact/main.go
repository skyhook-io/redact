// Redact reads logs, JSON or YAML from standard input, hides the passwords, API
// keys and tokens in it, and writes the rest unchanged.
//
//	kubectl logs -f my-pod | redact
//	kubectl get deploy my-app -o json | redact --json
//	redact --explain < app.log
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/skyhook-io/redact/internal/engine"
)

const usageText = `Usage: redact [--json] [--explain] < input > output

Reads text or JSON, hides the secrets in it, and writes the rest unchanged.

Flags:
  --json     read one JSON document: finds more than plain text mode, knows
             Kubernetes objects, and always writes valid JSON
  --explain  instead of the text, print line:column (or the path in JSON) and
             the rule for each secret
  -h         show this help

Examples:
  kubectl logs -f my-pod | redact
  kubectl get deploy my-app -o json | redact --json
  redact --explain < app.log
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // errors are printed below
	fs.Usage = func() {}
	explain := fs.Bool("explain", false, "")
	asJSON := fs.Bool("json", false, "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if _, werr := io.WriteString(out, usageText); werr != nil {
				fmt.Fprintf(errOut, "redact: %v\n", werr)
				return 1
			}
			return 0
		}
		msg := err.Error()
		if i := strings.LastIndex(msg, " -"); i >= 0 && len(msg)-i > len(" -x") {
			msg = msg[:i] + " -" + msg[i+1:] // as they are in the help text
		}
		fmt.Fprintf(errOut, "redact: %s; redact -h lists the flags\n", msg)
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "redact: unexpected argument %q; it reads standard input: redact < file\n", fs.Arg(0))
		return 2
	}
	var err error
	if *asJSON {
		err = runJSON(in, out, *explain)
	} else {
		err = runText(in, out, *explain)
	}
	if err != nil {
		fmt.Fprintf(errOut, "redact: %s\n", strings.TrimPrefix(err.Error(), "redact: "))
		return 1
	}
	return 0
}

// runText redacts line by line and writes each line as soon as it can, so that
// following a log works. With explain it writes "line:column rule" instead.
func runText(in io.Reader, out io.Writer, explain bool) error {
	br := bufio.NewReader(in)
	bw := bufio.NewWriter(out)
	var st engine.Stream
	n := 1
	write := func(lines string) error {
		if !explain {
			_, err := bw.WriteString(st.Text(lines))
			return err
		}
		fs := st.Find(lines)
		slices.SortStableFunc(fs, func(a, b engine.Finding) int { return cmp.Compare(a.Start, b.Start) })
		at := 0
		for line := range strings.Lines(lines) {
			for len(fs) > 0 && fs[0].Start < at+len(line) {
				fmt.Fprintf(bw, "%d:%d %s\n", n, fs[0].Start-at+1, fs[0].Rule)
				fs = fs[1:]
			}
			at += len(line)
			n++
		}
		_, err := bw.Write(nil) // an earlier error
		return err
	}
	for {
		line, rerr := br.ReadString('\n')
		if rerr != nil && rerr != io.EOF {
			return rerr
		}
		if err := write(st.Next(line)); err != nil {
			return err
		}
		if rerr == io.EOF {
			if err := write(st.Rest()); err != nil {
				return err
			}
			return bw.Flush()
		}
		if rest, _ := br.Peek(br.Buffered()); bytes.IndexByte(rest, '\n') < 0 {
			if err := bw.Flush(); err != nil {
				return err
			}
		}
	}
}
