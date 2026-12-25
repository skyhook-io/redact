package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/skyhook-io/redact/internal/engine"
)

const maxConfigBytes = 64 << 10

type configuration struct {
	rules      engine.Rules
	secretData *string // private setup payload for -c
	raw        []byte
	path       string
	count      int
	ids        bool
}

// No directory search: starting a command in someone else's checkout must
// never load their rules. Only an absent implicit file is optional.
func loadConfig(explicit *string, validateOnly bool) (configuration, error) {
	var path, home string
	if explicit != nil {
		path = *explicit
		if path == "" {
			return configuration{}, errors.New("--config needs a file path")
		}
	} else {
		var err error
		home, err = os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return configuration{}, nil
		}
		if home == os.DevNull {
			return configuration{}, nil
		}
		home = filepath.Clean(home)
		path = filepath.Join(home, ".config", "redact", "rules.json")
	}
	info, err := os.Stat(path)
	// The optional file can be absent, but a broken link to it or either
	// config directory must not silently turn off the user's rules.
	if explicit == nil && (errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)) {
		for p := path; p != home; p = filepath.Dir(p) {
			entry, e := os.Lstat(p)
			if errors.Is(e, os.ErrNotExist) || errors.Is(e, syscall.ENOTDIR) {
				continue
			}
			if e != nil {
				return configuration{}, e
			}
			if entry.Mode()&os.ModeSymlink != 0 {
				if _, e = os.Stat(p); e != nil {
					return configuration{}, e
				}
			}
			break
		}
		return configuration{}, nil
	}
	if err != nil {
		return configuration{}, err
	}
	if !info.Mode().IsRegular() {
		return configuration{}, fmt.Errorf("%s: expected a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return configuration{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return configuration{}, err
	}
	cfg, err := parseConfig(raw, validateOnly)
	if err != nil {
		return configuration{}, fmt.Errorf("%s: %w", path, err)
	}
	cfg.path = path
	if cfg.ids {
		cfg.rules.IDs = engine.NewIDKey()
	}
	return cfg, nil
}

func parseConfig(raw []byte, validateOnly bool) (configuration, error) {
	if len(raw) > maxConfigBytes {
		return configuration{}, errors.New("rules file exceeds 64 KiB")
	}
	if !utf8.Valid(raw) {
		return configuration{}, errors.New("rules file must be UTF-8")
	}
	// Decode also rejects duplicate names rather than silently losing a rule.
	doc, err := engine.Decode(raw)
	if err != nil {
		return configuration{}, err
	}
	obj, ok := doc.(map[string]any)
	if !ok {
		return configuration{}, errors.New("expected a JSON object with fields, patterns or ids")
	}
	for key, value := range obj {
		if key == "ids" {
			if _, ok := value.(bool); !ok {
				return configuration{}, errors.New("expected ids to be true or false")
			}
		} else if key != "fields" && key != "patterns" || value == nil {
			return configuration{}, errors.New("expected fields (array of names), patterns (object of named regexes) or ids (boolean)")
		}
	}
	var c engine.Config
	if json.Unmarshal(raw, &c) != nil {
		return configuration{}, errors.New("expected fields as an array of names and patterns as an object of named regexes")
	}
	count := len(c.Fields) + len(c.Patterns)
	if count == 0 && obj["ids"] == nil {
		return configuration{}, errors.New("rules file needs a field, a pattern or the ids setting")
	}
	rules, err := engine.Compile(c, validateOnly)
	if err != nil {
		return configuration{}, err
	}
	return configuration{rules: rules, raw: raw, count: count, ids: obj["ids"] == true}, nil
}

// secretEnv reads only explicitly named variables. Refer to a flag by
// position in case the caller passed a value instead of a name.
func secretEnv(names []string) ([]string, error) {
	var values []string
	seen := make(map[string]bool)
	for i, name := range names {
		if name == "" {
			return nil, fmt.Errorf("--secret-env #%d: expected a variable name", i+1)
		}
		for j, c := range name {
			if c != '_' && !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || j > 0 && (c >= '0' && c <= '9' || c == '-' || c == '.')) {
				return nil, fmt.Errorf("--secret-env #%d: expected a variable name", i+1)
			}
		}
		s, ok := os.LookupEnv(name)
		if !ok {
			return nil, fmt.Errorf("--secret-env #%d: variable is unset", i+1)
		}
		if len(s) < 6 || strings.ContainsAny(s, "\r\n") {
			return nil, fmt.Errorf("--secret-env #%d: expected at least 6 bytes on one line", i+1)
		}
		if !seen[s] {
			seen[s] = true
			values = append(values, s)
		}
	}
	return values, nil
}
