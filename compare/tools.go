// Package compare defines the secret-redaction tools compared by the harness.
package compare

import (
	"cmp"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os/exec"
	"runtime/debug"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/baum-ai/goredact"
	blredact "github.com/betterleaks/betterleaks/v2/redact"
	"github.com/docker/portcullis"
	flareredact "github.com/flare-collection/flare-redact/sdk/go"
	mask "github.com/koki-develop/mask-go"
	piishield "github.com/pii-shield/pii-shield/v3/pkg/scanner"
	"github.com/skyhook-io/redact"
)

// AllToolNames lists every registered tool in report order.
var AllToolNames = []string{
	"redact",
	"goredact",
	"goredact-deep",
	"mask-go",
	"betterleaks",
	"gitleaks",
	"portcullis",
	"flare-redact",
	"flare-redact-mask",
	"pii-shield",
	"detect-secrets",
}

// Tool wraps one redaction library with fixed, documented settings.
type Tool struct {
	Name     string
	Module   string
	Settings string
	Docs     string
	Text     func(string) (string, error)
	Object   func(any) (any, error)

	// Only for a tool in a process of its own.
	Version string               // what the process reports
	Busy    func() time.Duration // time spent in calls so far, as the process measures it
	Kill    func()
}

// Stopwatch starts measuring the calls of the tool. A tool in a process of its
// own measures them itself, so that the way there and back does not count.
func (t Tool) Stopwatch() (elapsed func() time.Duration) {
	if t.Busy != nil {
		before := t.Busy()
		return func() time.Duration { return t.Busy() - before }
	}
	start := time.Now()
	return func() time.Duration { return time.Since(start) }
}

// Options says where to find tools that are not Go modules.
type Options struct {
	Sources map[string]string // checkout directory by tool name
	Python  string            // interpreter for tools in Python, python3 if empty
}

// SkipError is the error of a tool that needs something Options does not give.
type SkipError struct{ Reason string }

func (e *SkipError) Error() string { return e.Reason }

// ToolPackage returns the Go import path compiled for each tool so dependency
// counts reflect only what the redaction API itself pulls in.
func ToolPackage(name string) string {
	switch name {
	case "redact":
		return "github.com/skyhook-io/redact"
	case "goredact", "goredact-deep":
		return "github.com/baum-ai/goredact"
	case "mask-go":
		return "github.com/koki-develop/mask-go"
	case "betterleaks":
		return "github.com/betterleaks/betterleaks/v2/redact"
	case "gitleaks":
		return "github.com/zricethezav/gitleaks/v8/detect"
	case "portcullis":
		return "github.com/docker/portcullis"
	case "flare-redact", "flare-redact-mask":
		return "github.com/flare-collection/flare-redact/sdk/go"
	case "pii-shield":
		return "github.com/pii-shield/pii-shield/v3/pkg/scanner"
	default:
		return ""
	}
}

// Tools initializes every compared tool once and returns them in report order.
func Tools() ([]Tool, error) {
	tools, _, err := Setup(Options{})
	return tools, err
}

// Setup initializes every compared tool once, except those that opts does not
// suffice for, and also reports the one-time setup duration per tool name.
func Setup(opts Options) ([]Tool, map[string]time.Duration, error) {
	setupTime := make(map[string]time.Duration, len(AllToolNames))
	tools := make([]Tool, 0, len(AllToolNames))
	for _, name := range AllToolNames {
		t0 := time.Now()
		tool, err := SetupOne(name, opts)
		if skip := (*SkipError)(nil); errors.As(err, &skip) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		setupTime[name] = time.Since(t0)
		tools = append(tools, tool)
	}
	return tools, setupTime, nil
}

//go:embed detect_secrets_worker.py
var detectSecretsWorker string

func setupDetectSecrets(opts Options) (Tool, error) {
	dir := opts.Sources["detect-secrets"]
	if dir == "" {
		return Tool{}, &SkipError{"needs Python and a checkout: -src detect-secrets=<dir>, and -python <path> if python3 has no PyYAML and requests"}
	}
	w, err := startWorker(cmp.Or(opts.Python, "python3"), "-I", "-c", detectSecretsWorker, dir)
	if err != nil {
		return Tool{}, fmt.Errorf("detect-secrets: %w", err)
	}
	return Tool{
		Name:   "detect-secrets",
		Module: "github.com/Yelp/detect-secrets",
		Settings: "scan_file on the text, all default plugins and default filters except the four that look at the file name " +
			"(is_invalid_file, is_non_text_file, is_lock_file, is_swagger_file), no verification; " +
			"it only reports values, and the comparison replaces each of them with [REDACTED]",
		Docs: "https://github.com/Yelp/detect-secrets",
		Text: func(s string) (string, error) {
			if !utf8.ValidString(s) {
				return s, nil // it passes over files that are not UTF-8
			}
			return w.text(s)
		},
		Version: w.version,
		Busy:    w.busyTime,
		Kill:    w.kill,
	}, nil
}

// SetupOne initializes a single registered tool by name.
func SetupOne(name string, opts Options) (Tool, error) {
	goredactText := func(eng *goredact.Engine) func(string) (string, error) {
		ctx := context.Background()
		return func(s string) (string, error) {
			var b strings.Builder
			b.Grow(len(s))
			_, err := eng.Redact(ctx, &b, strings.NewReader(s))
			if err != nil {
				return "", err
			}
			return b.String(), nil
		}
	}

	switch name {
	case "redact":
		_ = redact.Text("warmup")
		return Tool{
			Name:     "redact",
			Module:   "github.com/skyhook-io/redact",
			Settings: "none to set",
			Docs:     "https://github.com/skyhook-io/redact",
			Text: func(s string) (string, error) {
				return redact.Text(s), nil
			},
			Object: redact.Object,
		}, nil
	case "goredact":
		eng, err := goredact.New(goredact.Config{Profile: goredact.ProfileBalanced})
		if err != nil {
			return Tool{}, err
		}
		return Tool{
			Name:     "goredact",
			Module:   "github.com/baum-ai/goredact",
			Settings: "ProfileBalanced, default Marker ([REDACTED])",
			Docs:     "https://github.com/baum-ai/goredact",
			Text:     goredactText(eng),
		}, nil
	case "goredact-deep":
		eng, err := goredact.New(goredact.Config{Profile: goredact.ProfileDeep})
		if err != nil {
			return Tool{}, err
		}
		return Tool{
			Name:     "goredact-deep",
			Module:   "github.com/baum-ai/goredact",
			Settings: "ProfileDeep, default Marker ([REDACTED])",
			Docs:     "https://github.com/baum-ai/goredact",
			Text:     goredactText(eng),
		}, nil
	case "mask-go":
		masker := mask.New(mask.WithPatterns(mask.AllBuiltinPatterns()...))
		return Tool{
			Name:     "mask-go",
			Module:   "github.com/koki-develop/mask-go",
			Settings: "AllBuiltinPatterns(), default '*' mask",
			Docs:     "https://github.com/koki-develop/mask-go",
			Text: func(s string) (string, error) {
				return masker.Mask(s), nil
			},
		}, nil
	case "betterleaks":
		bl, err := blredact.New()
		if err != nil {
			return Tool{}, err
		}
		return Tool{
			Name:     "betterleaks",
			Module:   "github.com/betterleaks/betterleaks/v2",
			Settings: "redact.New() default rules and [REDACTED] replacement",
			Docs:     "https://github.com/betterleaks/betterleaks",
			Text:     bl.String,
		}, nil
	case "gitleaks":
		return setupGitleaks()
	case "portcullis":
		_ = portcullis.Redact("warmup")
		return Tool{
			Name:     "portcullis",
			Module:   "github.com/docker/portcullis",
			Settings: "default ruleset (includes card/IBAN/SSN; no option to disable), [REDACTED] marker",
			Docs:     "https://github.com/docker/portcullis",
			Text: func(s string) (string, error) {
				return portcullis.Redact(s), nil
			},
		}, nil
	case "flare-redact":
		flarePolicy, err := flareredact.Compile(flareredact.Options{
			Disable: []string{"email", "obfuscated_email", "credit_card", "iban"},
		})
		if err != nil {
			return Tool{}, err
		}
		return Tool{
			Name:     "flare-redact",
			Module:   "github.com/flare-collection/flare-redact/sdk/go",
			Settings: "Compile(Options{Disable: [email, obfuscated_email, credit_card, iban]})",
			Docs:     "https://github.com/flare-collection/flare-redact",
			Text:     flarePolicy.RedactString,
			Object:   flarePolicy.Redact,
		}, nil
	case "flare-redact-mask":
		// The default leaves the start of a token, as in ghp_***, which the report
		// counts as partly shown. With a fixed mask flare-redact hides all of it, and
		// more of the text around it.
		flareMask, err := flareredact.Compile(flareredact.Options{
			Disable: []string{"email", "obfuscated_email", "credit_card", "iban"},
			Mask:    "[REDACTED]",
		})
		if err != nil {
			return Tool{}, err
		}
		return Tool{
			Name:     "flare-redact-mask",
			Module:   "github.com/flare-collection/flare-redact/sdk/go",
			Settings: "as above, with Mask: [REDACTED]",
			Docs:     "https://github.com/flare-collection/flare-redact",
			Text:     flareMask.RedactString,
			Object:   flareMask.Redact,
		}, nil
	case "pii-shield":
		cfg := piishield.DefaultConfig()
		cfg.Salt = []byte("the same in every run")
		scanner := piishield.NewScanner(cfg)
		return Tool{
			Name:     "pii-shield",
			Module:   "github.com/pii-shield/pii-shield/v3",
			Settings: "DefaultConfig() (includes cards, phone numbers, emails, ID numbers and dates of birth; no option to disable) with a fixed Salt, [HIDDEN:<hash>] marker",
			Docs:     "https://github.com/pii-shield/pii-shield",
			Text: func(s string) (string, error) {
				return scanner.ScanAndRedactText(s), nil
			},
		}, nil
	case "detect-secrets":
		return setupDetectSecrets(opts)
	default:
		return Tool{}, fmt.Errorf("unknown tool %q (valid: %s)", name, strings.Join(AllToolNames, ", "))
	}
}

// IsValidToolName reports whether name is a registered tool.
func IsValidToolName(name string) bool {
	return slices.Contains(AllToolNames, name)
}

// ModuleVersion returns the version of modPath from runtime/debug build info.
func ModuleVersion(modPath string) string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	if info.Main.Path == modPath {
		if info.Main.Version != "" {
			return info.Main.Version
		}
		return "local"
	}
	for _, dep := range info.Deps {
		if dep.Path == modPath {
			if dep.Replace != nil {
				if dep.Replace.Version != "" {
					return dep.Replace.Version
				}
				return "local (" + dep.Replace.Path + ")"
			}
			if dep.Version != "" {
				return dep.Version
			}
		}
	}
	return "unknown"
}

// OutsideModuleCount returns how many third-party Go modules pkg compiles in
// (excluding the standard library and its own module). It returns -1 if go list
// cannot run in dir.
func OutsideModuleCount(dir, pkg string) int {
	if pkg == "" {
		return -1
	}
	ownCmd := exec.Command("go", "list", "-mod=readonly", "-f", "{{.Module.Path}}", pkg)
	ownCmd.Dir = dir
	ownOut, err := ownCmd.Output()
	if err != nil {
		return -1
	}
	own := strings.TrimSpace(string(ownOut))

	depsCmd := exec.Command("go", "list", "-mod=readonly", "-deps", "-f", "{{if .Module}}{{.Module.Path}}{{end}}", pkg)
	depsCmd.Dir = dir
	depsOut, err := depsCmd.Output()
	if err != nil {
		return -1
	}
	seen := map[string]struct{}{}
	for _, line := range strings.Split(string(depsOut), "\n") {
		m := strings.TrimSpace(line)
		if m == "" || m == own {
			continue
		}
		seen[m] = struct{}{}
	}
	return len(seen)
}
