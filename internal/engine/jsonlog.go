package engine

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// The scanner splits on LF. A CR can still separate JSON tokens.
func skipJSONSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
		i++
	}
	return i
}

// Only consider name/key after a comma, never as the first field.
// The common {"name":"LOG_LEVEL","value":"info"} needs no extra work.
func (r Rules) matchJSONLog(line string, _, at int, out []Finding) ([]Finding, int) {
	pair := line[at] != '"'
	if pair {
		at++
		i := at
		for i > 0 && (line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == '\r') {
			i--
		}
		if i == 0 || line[i-1] != ',' {
			return out, at
		}
	}
	end := at + 2 + strings.IndexByte(line[at+1:], '"')
	i := skipJSONSpace(line, end)
	if i == len(line) || line[i] != ':' {
		return out, end
	}
	i = skipJSONSpace(line, i+1)
	if i == len(line) {
		return out, end
	}
	if pair {
		if line[i] != '"' {
			return out, end
		}
		_, after := scanQuoted(line, i+1, '"', 0)
		if after <= i+1 || line[after-1] != '"' {
			return out, after
		}
		name := jsonString(line[i:after])
		if c, _ := classifyAny(name); !c.maybe() && !r.customPairName(name) {
			return out, after
		}
	} else if line[i] != '[' {
		return out, end
	}
	s := strings.TrimRight(line, " \t\r")
	if s[len(s)-1] != '}' && s[len(s)-1] != ']' {
		return out, len(line)
	}
	// Bound retries when the log prefix itself contains brackets, e.g. [INFO].
	start := strings.TrimLeft(strings.TrimPrefix(s, "\uFEFF"), " \t\r")
	attempts := 0
	for i := 0; i < min(256, len(start)) && attempts < 3; i++ {
		if start[i] != '{' && start[i] != '[' || i > 0 && !strings.ContainsRune(" \t\r:=])-|>", rune(start[i-1])) {
			continue
		}
		attempts++
		if doc := start[i:]; json.Valid([]byte(doc)) {
			return r.jsonFields(doc, len(s)-len(doc), out), len(line)
		}
	}
	return out, len(line)
}

// Record value positions per object, including the positions of arguments
// split between command and args. Only commit new findings for an unambiguous
// document. Duplicate keys and excessive nesting leave the plain scan intact.
func (r Rules) jsonFields(doc string, offset int, out []Finding) []Finding {
	base := len(out)
	var objects []map[string]int
	level := 0
	depth := 0
	for i := 0; i < len(doc); i++ {
		switch doc[i] {
		case '[', '{':
			if depth >= maxDepth {
				return out[:base]
			}
			depth++
			if doc[i] == '{' {
				if level == len(objects) {
					objects = append(objects, nil)
				}
				if objects[level] == nil {
					objects[level] = make(map[string]int)
				}
				level++
			}
		case ']', '}':
			if doc[i] == '}' {
				level--
				fields := objects[level]
				out = r.jsonPair(doc, fields, "value", out)
				out = r.jsonPair(doc, fields, "Value", out)
				if fields["command"] != 0 || fields["args"] != 0 {
					out = jsonCommand(doc, fields, out)
				}
				// Avoid repeatedly clearing a large map for small siblings.
				if len(fields) > 16 {
					objects[level] = nil
				} else {
					clear(fields)
				}
			}
			depth--
		case '"':
			end, after := scanQuoted(doc, i+1, '"', 0)
			colon := skipJSONSpace(doc, after)
			if colon < len(doc) && doc[colon] == ':' {
				fields := objects[level-1]
				key := jsonString(doc[i : end+1])
				if fields[key] != 0 {
					return out[:base]
				}
				fields[key] = skipJSONSpace(doc, colon+1)
			}
			i = after - 1
		}
	}
	for i := base; i < len(out); i++ {
		out[i].Start += offset
		out[i].End += offset
	}
	return out
}

// Input has already passed json.Valid.
func jsonString(quoted string) string {
	s := quoted[1 : len(quoted)-1]
	if !strings.Contains(s, `\`) && utf8.ValidString(s) {
		return s
	}
	var decoded string
	_ = json.Unmarshal([]byte(quoted), &decoded)
	return decoded
}

// Parameter Store can put the configured name at the end of a path.
func (r Rules) customPairName(name string) bool {
	return r.idx != nil && r.idx.hasField(name[strings.LastIndexByte(name, '/')+1:])
}

func (r Rules) jsonPair(doc string, fields map[string]int, key string, out []Finding) []Finding {
	v := fields[key]
	if v == 0 || doc[v] != '"' {
		return out
	}
	for _, k := range pairNames(key) {
		at := fields[k]
		if at <= v || doc[at] != '"' {
			continue
		}
		_, next := scanQuoted(doc, at+1, '"', 0)
		name := jsonString(doc[at:next])
		end, after := scanQuoted(doc, v+1, '"', 0)
		s := jsonString(doc[v:after])
		if s == "" || IsMarker(s) {
			continue
		}
		if r.customPairName(name) {
			return append(out, Finding{Start: v + 1, End: end})
		}
		if c, _ := classifyAny(name); !c.maybe() {
			continue
		}
		ctx := mapFieldCtx(walkCtx{}, key, false, false, name, s)
		if ctx.directHide {
			if part, keep := literal(s, span{0, len(s)}); !keep {
				return jsonSpans(doc, v+1, s, []Finding{{Start: part.start, End: part.end}}, out)
			}
		} else if ctx.weak.maybe() && ctx.weak.fitsValue(s, ctx.env) {
			return append(out, Finding{Start: v + 1, End: end})
		}
	}
	return out
}

func jsonCommand(doc string, fields map[string]int, out []Finding) []Finding {
	var args []string
	var starts []int
	cmdLen := 0
	for _, key := range []string{"command", "args"} {
		i := fields[key]
		if i == 0 || doc[i] != '[' {
			continue
		}
		for i = skipJSONSpace(doc, i+1); doc[i] != ']'; i = skipJSONSpace(doc, i+1) {
			if doc[i] != '"' {
				// Keep any complete command before the gap, but never
				// join flags to values across a non-string element.
				out = jsonArguments(doc, args, starts, key == "args" && cmdLen == 0 && fields["image"] != 0, out)
				args, starts = nil, nil
				break
			}
			_, after := scanQuoted(doc, i+1, '"', 0)
			starts = append(starts, i+1)
			args = append(args, jsonString(doc[i:after]))
			i = skipJSONSpace(doc, after)
			if doc[i] != ',' {
				break
			}
		}
		if key == "command" {
			cmdLen = len(args)
		}
	}
	return jsonArguments(doc, args, starts, cmdLen == 0 && fields["image"] != 0, out)
}

func jsonArguments(doc string, args []string, starts []int, argsOnly bool, out []Finding) []Finding {
	if len(args) < 2 {
		return out
	}
	matches := commandArguments(args, argsOnly)
	var flags argumentFlags
	for i, arg := range args {
		fs, handled := matches[i]
		if flags.hides(arg, handled) && !isOption(arg) {
			if v, keep := literal(arg, span{0, len(arg)}); !keep {
				fs = append(fs, Finding{Start: v.start, End: v.end})
			}
		}
		if len(fs) > 0 {
			out = jsonSpans(doc, starts[i], arg, fs, out)
		}
	}
	return out
}

// Map decoded ranges back to the original JSON string. A flag and its
// value can share a string, and a cookie argument can have several values.
func jsonSpans(doc string, start int, s string, fs, out []Finding) []Finding {
	var cuts []cut
	pos := start
	for i, r := range s {
		size := utf8.RuneLen(r)
		raw := size
		switch {
		case doc[pos] == '\\':
			raw = 2
			if doc[pos+1] == 'u' {
				raw = 6
				if r > 0xffff {
					raw = 12
				}
			}
		case r == utf8.RuneError:
			_, raw = utf8.DecodeRuneInString(doc[pos:])
		}
		pos += raw
		if raw != size {
			cuts = append(cuts, cut{i + size, pos - start - i - size})
		}
	}
	for _, f := range fs {
		out = append(out, Finding{Start: start + originalOffset(cuts, f.Start), End: start + originalOffset(cuts, f.End)})
	}
	return out
}
