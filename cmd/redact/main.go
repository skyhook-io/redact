// Redact reads logs, JSON or YAML from a file or standard input, hides the passwords, API
// keys and tokens in it, and writes the rest unchanged.
//
//	kubectl logs -f my-pod | redact
//	kubectl get deploy my-app -o json | redact --json
//	redact --explain < app.log
//	redact -c 'terraform plan'
//	redact install claude-code
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/skyhook-io/redact/internal/engine"
)

const usageText = `Usage: redact [--ids] [--config file] [--secret-env NAME] [--json | --jsonl] [--explain | --check] [file]
       redact [--ids] [--config file] [--secret-env NAME] -c 'command'
       redact install claude-code|codex [--prompts=redact|block|off]

Reads one file or standard input (-) and writes redacted text to standard output.

Flags:
  --ids      give equal hidden values the same ID within this run only.
             Use --ids=false to override "ids": true in your rules file.
  --secret-env NAME
             also hide the exact value of this environment variable (repeatable).
             Requires one line of UTF-8, at least 6 bytes. Unset variables fail.
  --config file
             add fields and patterns from this JSON file instead of
             ~/.config/redact/rules.json (optional). Built-ins stay on.
  -c 'command'
             run a shell command, hide the secrets in what it prints, and exit
             with its exit code; not for commands that ask questions;
             on Windows only where there is bash or sh
  --json     read one JSON document: finds more than plain text mode, knows
             Kubernetes objects, and always writes valid JSON
  --jsonl    read one JSON value per line, stopping at the first invalid line
  --check    print no output and exit 0 if clean, 1 if redaction would change
             the input, or 2 on error
  --explain  print the location and rule for each secret (line:column in text,
             path in JSON, line:path in JSON Lines)
  --version  print the version
  -h         show this help

Coding agents:
  redact install claude-code    hide secrets in shell output and MCP results
  redact install codex          before the agent reads them
    --prompts=redact            mask and continue (Claude Code mod + blocking hook)
    --prompts=block             stop on a likely secret (also --prompts)
    --prompts=off               leave prompts unchecked (also --no-prompts)
                                first terminal install asks, reinstalls keep your choice
  redact uninstall ...          undo that (--prompts removes only prompt protection)
  redact doctor [agent]         check local setup for claude-code or codex
  redact hook [codex]           check tool results (--prompts for submissions)
Others, and your own code: https://github.com/skyhook-io/redact/blob/main/docs/agents.md

Examples:
  echo 'password=hunter2' | redact
  kubectl logs -f my-pod | redact
  kubectl get deploy my-app -o json | redact --json
  redact --explain app.log
  redact --check app.log
  redact -c 'terraform plan'
`

// version is set when a release is built.
var version string

// versionText falls back to what go install and go build know.
func versionText() string {
	if info, ok := debug.ReadBuildInfo(); ok && version == "" {
		return info.Main.Version
	}
	return version
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == filterFlag {
		os.Exit(report(runFilter(os.Args[2]), os.Stderr))
	}
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) == 0 && isTerminal(in) { // typed on its own, as jq and yq do
		io.WriteString(errOut, usageText)
		return 2
	}
	if len(args) > 0 && (args[0] == "hook" || args[0] == "install" || args[0] == "uninstall" || args[0] == "doctor") {
		var choice string
		for i, arg := range args[1:] {
			if arg != "--prompts" && !(args[0] == "install" && (arg == "--no-prompts" || strings.HasPrefix(arg, "--prompts="))) {
				continue
			}
			if args[0] == "doctor" {
				break
			}
			choice = arg
			args = slices.Concat(args[:i+1], args[i+2:])
			break
		}
		known := len(args) == 2
		if known {
			_, known = agents[args[1]]
		}
		switch {
		case args[0] == "doctor" && (len(args) == 1 || known):
			return report(doctor(args[1:], out), errOut)
		case args[0] == "hook" && (len(args) == 1 || known):
			if choice == "--prompts" {
				return report(runPromptHook(known && args[1] == "codex", in, out), errOut)
			}
			return report(runHook(known && args[1] == "codex", in, out), errOut)
		case args[0] == "install" && known:
			switch choice {
			case "--prompts", "--prompts=block":
				choice = "block"
			case "--no-prompts", "--prompts=off":
				choice = "off"
			case "--prompts=redact":
				if args[1] == "codex" {
					fmt.Fprintln(errOut, "redact: Codex cannot rewrite prompts. Choose --prompts=block or --prompts=off")
					return 2
				}
				choice = "redact"
			case "":
			default:
				fmt.Fprintln(errOut, "redact: choose --prompts=redact, --prompts=block or --prompts=off")
				return 2
			}
			return report(install(args[1], choice, in, out), errOut)
		case args[0] == "uninstall" && known:
			return report(uninstall(args[1], choice == "--prompts", out), errOut)
		}
		names := strings.Join(slices.Sorted(maps.Keys(agents)), " or ")
		fmt.Fprintf(errOut, "redact: hook, install, doctor and uninstall go with %s\n", names)
		return 2
	}
	return runFlags(args, in, out, errOut)
}

// isTerminal checks either end of an interactive exchange.
// /dev/null is a device too, but redact < /dev/null must print nothing.
var isTerminal = func(stream any) bool {
	f, ok := stream.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(info, null)
}

func report(err error, errOut io.Writer) int {
	if err != nil {
		fmt.Fprintf(errOut, "redact: %s\n", strings.TrimPrefix(err.Error(), "redact: "))
		return 1
	}
	return 0
}

func runFlags(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // errors are printed below
	fs.Usage = func() {}
	ids := fs.Bool("ids", false, "")
	check := fs.Bool("check", false, "")
	explain := fs.Bool("explain", false, "")
	asJSON := fs.Bool("json", false, "")
	asJSONL := fs.Bool("jsonl", false, "")
	showVersion := fs.Bool("version", false, "")
	var command, configPath *string
	var names []string
	// Validate after parsing. flag includes the argument in callback errors.
	fs.Func("secret-env", "", func(s string) error { names = append(names, s); return nil })
	fs.Func("config", "", func(s string) error { configPath = &s; return nil })
	fs.Func("c", "", func(s string) error { command = &s; return nil })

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
		// A parse error may quote an argument before we have the values
		// needed to sanitize it, even if --secret-env comes later.
		for _, arg := range args {
			name, _, _ := strings.Cut(arg, "=")
			if name == "--secret-env" || name == "-secret-env" {
				msg = "invalid flags with --secret-env"
				break
			}
		}
		fmt.Fprintf(errOut, "redact: %s; redact -h lists the flags\n", msg)
		return 2
	}
	if fs.NArg() > 1 || fs.NArg() == 1 && (command != nil || *showVersion) {
		fmt.Fprintln(errOut, "redact: expected at most one input file after the flags, or none with -c or --version")
		return 2
	}
	if *asJSON && *asJSONL {
		fmt.Fprintln(errOut, "redact: choose either --json or --jsonl")
		return 2
	}
	if *check && (*explain || command != nil || *showVersion) {
		fmt.Fprintln(errOut, "redact: --check cannot be combined with --explain, -c or --version")
		return 2
	}
	if *showVersion {
		_, err := fmt.Fprintln(out, "redact", versionText())
		return report(err, errOut)
	}
	values, err := secretEnv(names)
	if err != nil {
		report(err, errOut)
		return 2
	}
	cfg, err := loadConfig(configPath, command != nil)
	if err != nil {
		for _, value := range values {
			if strings.Contains(err.Error(), value) {
				err = errors.New("cannot load rules file")
				break
			}
		}
	} else if len(values) > 0 {
		cfg.rules, err = cfg.rules.WithSecrets(values...)
		if err == nil && command != nil {
			// Environment values cannot contain NUL. Use it between values.
			data := strings.Join(values, "\x00")
			cfg.secretData = &data
		}
	}
	if err != nil {
		report(err, errOut)
		return 2
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "ids" {
			if *ids && cfg.rules.IDs == nil {
				cfg.rules.IDs = engine.NewIDKey()
			} else if !*ids {
				cfg.rules.IDs = nil
			}
		}
	})
	if command != nil {
		if *asJSON || *asJSONL || *explain {
			fmt.Fprintln(errOut, "redact: -c can't be used with --json, --jsonl or --explain; use a pipe: command | redact --json")
			return 2
		}
		i, o, e, ok := asFiles(in, out, errOut)
		if !ok {
			return report(errors.New("-c needs real files"), errOut)
		}
		return runCommand(*command, i, o, e, cfg)
	}
	mode := modeRedact
	if *check {
		mode = modeCheck
	} else if *explain {
		mode = modeExplain
	}
	process := cfg.runText
	if *asJSON {
		process = cfg.runJSON
	} else if *asJSONL {
		process = cfg.runJSONLines
	}
	err = runInput(fs.Args(), in, out, process, mode)
	if err == errWouldChange {
		return 1
	}
	if err != nil && len(values) > 0 {
		err = errors.New(cfg.rules.Diagnostic(err.Error()))
	}
	if *check && err != nil {
		report(err, errOut)
		return 2
	}
	return report(err, errOut)
}

type outputMode int

const (
	modeRedact outputMode = iota
	modeExplain
	modeCheck
)

var errWouldChange = errors.New("redaction would change the input")

func runInput(args []string, in io.Reader, out io.Writer, process func(io.Reader, io.Writer, outputMode) error, mode outputMode) error {
	if len(args) == 1 && args[0] != "-" {
		file, err := os.Open(args[0])
		if err != nil {
			return err
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if info.IsDir() {
			return errors.New("expected a file, got a directory")
		}
		if dst, ok := out.(*os.File); mode != modeCheck && ok && info.Mode().IsRegular() && sameFile(file, dst) {
			return errors.New("input and output are the same file")
		}
		in = file
	}
	return process(in, out, mode)
}

// runText redacts line by line and writes each line as soon as it can, so that
// following a log works. With explain it writes "line:column rule" instead.
func (cfg configuration) runText(in io.Reader, out io.Writer, mode outputMode) error {
	br := bufio.NewReader(in)
	bw := bufio.NewWriter(out)
	st := engine.Stream{Rules: cfg.rules}
	n := 1
	changed := false
	write := func(lines string) error {
		if mode == modeCheck {
			// Keep reading after a match so a later I/O error wins.
			if !changed && st.Text(lines) != lines {
				changed = true
			}
			return nil
		}
		if mode == modeRedact {
			_, err := bw.WriteString(st.Text(lines))
			return err
		}
		fs := st.Find(lines)
		// Raw and decoded matches can report the same column and rule.
		slices.SortFunc(fs, func(a, b engine.Finding) int {
			return cmp.Or(cmp.Compare(a.Start, b.Start), strings.Compare(a.Rule, b.Rule))
		})
		fs = slices.CompactFunc(fs, func(a, b engine.Finding) bool {
			return a.Start == b.Start && a.Rule == b.Rule
		})
		at := 0
		for line := range strings.Lines(lines) {
			for len(fs) > 0 && fs[0].Start < at+len(line) {
				fmt.Fprintf(bw, "%d:%d %s\n", n, fs[0].Start-at+1, cfg.rules.Diagnostic(fs[0].Rule))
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
			if changed {
				return errWouldChange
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
