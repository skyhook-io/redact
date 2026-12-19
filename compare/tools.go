// Package compare defines the secret-redaction tools compared by the harness.
package compare

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/baum-ai/goredact"
	blredact "github.com/betterleaks/betterleaks/v2/redact"
	"github.com/docker/portcullis"
	flareredact "github.com/flare-collection/flare-redact/sdk/go"
	mask "github.com/koki-develop/mask-go"
	"github.com/skyhook-io/redact"
)

// AllToolNames lists every registered tool in report order.
var AllToolNames = []string{
	"redact",
	"goredact",
	"goredact-deep",
	"mask-go",
	"betterleaks",
	"portcullis",
	"flare-redact",
	"flare-redact-mask",
}

// Tool wraps one redaction library with fixed, documented settings.
type Tool struct {
	Name     string
	Module   string
	Settings string
	Docs     string
	Text     func(string) (string, error)
	Object   func(any) (any, error)
}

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
	case "portcullis":
		return "github.com/docker/portcullis"
	case "flare-redact", "flare-redact-mask":
		return "github.com/flare-collection/flare-redact/sdk/go"
	default:
		return ""
	}
}

// Tools initializes every compared tool once and returns them in report order.
func Tools() ([]Tool, error) {
	tools, _, err := Setup()
	return tools, err
}

// Setup initializes every compared tool once and also reports the one-time
// setup duration per tool name.
func Setup() ([]Tool, map[string]time.Duration, error) {
	setupTime := make(map[string]time.Duration, len(AllToolNames))
	tools := make([]Tool, 0, len(AllToolNames))
	for _, name := range AllToolNames {
		t0 := time.Now()
		tool, err := SetupOne(name)
		if err != nil {
			return nil, nil, err
		}
		setupTime[name] = time.Since(t0)
		tools = append(tools, tool)
	}
	return tools, setupTime, nil
}

// SetupOne initializes a single registered tool by name.
func SetupOne(name string) (Tool, error) {
	goredactText := func(eng *goredact.Engine) func(string) (string, error) {
		ctx := context.Background()
		return func(s string) (string, error) {
			var b bytes.Buffer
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
