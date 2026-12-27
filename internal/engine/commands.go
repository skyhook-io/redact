package engine

import (
	"slices"
	"strings"
)

// A command takes a password in an argument whose name does not tell, such as
// -p or -a.
type command struct {
	name string
	// sub is the subcommand that takes it, if only one does.
	sub string
	// flag is the option before the password: "-p" for "-p PASSWORD" and
	// "-pPASSWORD". If empty, the password is the first argument after sub.
	flag string
	// long is another name of the flag.
	long string
	// glued says that the password must follow the flag without a space.
	glued bool
	// runs says that another command follows the options.
	runs bool
}

var commands = []command{
	{name: "sshpass", flag: "-p", runs: true},
	{name: "docker", sub: "login", flag: "-p"},
	{name: "podman", sub: "login", flag: "-p"},
	{name: "helm", sub: "login", flag: "-p"},
	{name: "az", sub: "login", flag: "-p"},
	{name: "mysql", flag: "-p", glued: true},
	{name: "mysqldump", flag: "-p", glued: true},
	{name: "mysqladmin", flag: "-p", glued: true},
	{name: "mariadb", flag: "-p", glued: true},
	{name: "redis-cli", flag: "-a", long: "--pass"},
	{name: "mongosh", flag: "-p"},
	{name: "vault", sub: "login"},
}

func commandDetectors() []detector {
	byName := map[string]command{}
	var names []string
	for _, c := range commands {
		byName[c.name] = c
		names = append(names, c.name+" ")
	}
	return []detector{
		{
			id:      "command-password",
			anchors: names,
			match: func(line string, from, at int, out []Finding) ([]Finding, int) {
				end := at + strings.IndexByte(line[at:], ' ')
				if at > 0 && isNameByte(line[at-1]) {
					return out, end
				}
				return matchCommand(line, end, byName[line[at:end]], out)
			},
		},
		{
			id:      "httpie-credentials",
			anchors: []string{"http ", "https ", "http\t", "https\t"},
			match:   matchHTTPie,
		},
		{
			id:      "sql-password",
			anchors: []string{"identified by ", "identified with "},
			fold:    true,
			match:   matchSQLPassword,
		},
		{
			id:      "postgres-password",
			anchors: []string{" password '"},
			fold:    true,
			match: func(line string, from, at int, out []Finding) ([]Finding, int) {
				i := at + len(" password ")
				before := strings.ToLower(line[max(from, at-maxHarmlessLen):at])
				if strings.HasSuffix(before, "with") || strings.HasSuffix(before, "encrypted") ||
					(strings.Contains(before, "create ") || strings.Contains(before, "alter ")) &&
						(strings.Contains(before, " user ") || strings.Contains(before, " role ")) {
					return hideArgument(line, i, out)
				}
				return out, i
			},
		},
		{
			id:      "kubectl-secret",
			anchors: []string{"--from-literal"},
			match:   matchFromLiteral,
		},
		{
			id:      "password-stdin",
			anchors: []string{"--password-stdin", "--with-token"},
			match:   matchPasswordStdin,
		},
		{
			id:      "openssl-password",
			anchors: []string{"-passin pass:", "-passout pass:", "-pass pass:"},
			match: func(line string, from, at int, out []Finding) ([]Finding, int) {
				start := at + strings.IndexByte(line[at:], ':') + 1
				return hideArgument(line, start, out)
			},
		},
	}
}

// matchCommand reads the arguments of c, which start at i, up to the end of the
// command.
func matchCommand(line string, i int, c command, out []Finding) ([]Finding, int) {
	inSub := c.sub == ""
	for {
		i = skipHSpace(line, i)
		if i >= len(line) || strings.IndexByte("|;&)`#", line[i]) >= 0 {
			return out, i
		}
		end := argumentEnd(line, i)
		if end == i {
			return out, i
		}
		v := unquote(line, i, end)
		switch arg := line[v.start:v.end]; {
		case !inSub:
			if nestedCommandName(commandName(arg)) && line[end:min(end+1, len(line))] == " " || strings.IndexByte(arg, ' ') > 0 {
				return out, i // docker run redis redis-cli -a …, or sh -c "redis-cli -a …"
			}
			inSub = arg == c.sub
		case c.flag == "" && !strings.HasPrefix(arg, "-"):
			if isCredential(arg) {
				out = append(out, Finding{Start: v.start, End: v.end})
			}
			return out, end
		case c.flag != "" && arg == c.flag || c.long != "" && arg == c.long:
			if c.glued {
				return out, end // it asks for the password
			}
			if i = skipHSpace(line, end); isOption(line[i:]) {
				return out, i
			}
			return hideArgument(line, i, out)
		case c.long != "" && strings.HasPrefix(arg, c.long+"="):
			return hideArgument(line, v.start+len(c.long)+1, out)
		case c.flag != "" && strings.HasPrefix(arg, c.flag):
			return hideArgument(line, v.start+len(c.flag), out)
		case c.runs && !strings.HasPrefix(arg, "-"):
			return out, i // sshpass -e ssh -p 2222
		}
		i = end
	}
}

// commandArguments returns what to hide in the arguments of a command given as a
// list, such as ["mysql", "-psecret"], by position in the list.
func commandArguments(args []string, argsOnly bool) map[int][]Finding {
	found := map[int][]Finding{}
	left := 4
	for i, arg := range args {
		// Look for nested commands such as docker run redis redis-cli -a …
		if left > 0 && (i == 0 && !argsOnly && isKnownCommand(arg) || nestedCommandName(commandName(arg))) {
			left--
			for j, fs := range argumentsOf(args, i) {
				if found[j] == nil {
					found[j] = fs
					continue
				}
				found[j] = append(found[j], fs...)
			}
		}
	}
	return found
}

// argumentsOf is commandArguments for the command at args[first].
func argumentsOf(args []string, first int) map[int][]Finding {
	switch commandName(args[first]) {
	case "http", "https":
		var auth httpieAuth
		for i, arg := range args[1:] {
			if arg == "--" {
				break
			}
			auth.read(arg, i+1)
		}
		found := map[int][]Finding{}
		for _, v := range auth.values {
			found[v.pos] = auth.hide(args[v.pos], v.span, false, nil)
		}
		return found
	case "jq":
		found := map[int][]Finding{}
		for i := first + 1; i+2 < len(args); i++ {
			if args[i] == "--" {
				break
			}
			if args[i] != "--arg" {
				continue
			}
			c, plural := classify(args[i+1])
			i += 2
			value := args[i]
			v, keep := literal(value, span{0, len(value)})
			if !keep && !(plural && isPlainNumber(value)) && (c.likely() || c.maybe() && c.fits(value[v.start:v.end])) {
				found[i] = []Finding{{Start: v.start, End: v.end}}
			}
		}
		return found
	case "curl":
		return curlArguments(args, first+1)
	case "kubectl":
		return literalArguments(args, first+1)
	}
	j := slices.IndexFunc(commands, func(c command) bool { return c.name == commandName(args[first]) })
	if j < 0 {
		return nil
	}
	c := commands[j]
	inSub := c.sub == ""
	hide := func(i, start int) map[int][]Finding {
		if i >= len(args) {
			return nil
		}
		v, isHarmless := literal(args[i], span{start, len(args[i])})
		if isHarmless {
			return nil
		}
		return map[int][]Finding{i: {{Start: v.start, End: v.end}}}
	}
	for i := first + 1; i < len(args); i++ {
		switch arg := args[i]; {
		case !inSub:
			inSub = arg == c.sub
		case c.flag == "" && !strings.HasPrefix(arg, "-"):
			if !isCredential(arg) {
				return nil
			}
			return hide(i, 0)
		case c.flag != "" && arg == c.flag || c.long != "" && arg == c.long:
			if c.glued || i+1 < len(args) && isOption(args[i+1]) {
				return nil
			}
			return hide(i+1, 0)
		case c.long != "" && strings.HasPrefix(arg, c.long+"="):
			return hide(i, len(c.long)+1)
		case c.flag != "" && strings.HasPrefix(arg, c.flag):
			return hide(i, len(c.flag))
		case c.runs && !strings.HasPrefix(arg, "-"):
			return nil
		}
	}
	return nil
}

// commandName returns the name of the program that arg starts, which is not
// that of a URL or an image.
func commandName(arg string) string {
	if i := strings.LastIndexByte(arg, '/'); i > 0 && arg[0] != '/' && arg[0] != '.' {
		return ""
	}
	return arg[strings.LastIndexByte(arg, '/')+1:]
}

// isOption reports whether s starts with an option, such as -v, --verbose or
// -name=x, and not with a password that happens to start with a dash.
func isOption(s string) bool {
	if len(s) < 2 || s[0] != '-' {
		return s == "-"
	}
	if s[1] == '-' {
		return len(s) == 2 || !isWord(s[2]) || isAlpha(s[2])
	}
	if !isAlpha(s[1]) {
		return false
	}
	for i := 2; i < min(len(s), maxHarmlessLen); i++ {
		if c := s[i]; isSpace(c) || c == '=' || c == '"' || c == '\'' || c == ',' || c == '\\' {
			break
		} else if !isLower(c) && c != '-' {
			return false
		}
	}
	return true
}

func isKnownCommand(arg string) bool {
	name := commandName(arg)
	return name == "http" || name == "https" || name == "jq" || nestedCommandName(name)
}

// Only recognize HTTPie and jq at the start. For example, the http in
// --scheme http -a host:port is an option value.
func nestedCommandName(name string) bool {
	return name == "curl" || name == "kubectl" || slices.ContainsFunc(commands, func(c command) bool { return c.name == name })
}

// literalArguments is commandArguments for kubectl create secret, whose
// --from-literal can be an argument of its own.
func literalArguments(args []string, i int) map[int][]Finding {
	found := map[int][]Finding{}
	if !slices.Contains(args[i:], "secret") {
		if slices.Contains(args[i:], "configmap") || slices.Contains(args[i:], "cm") {
			for ; i < len(args); i++ {
				found[i] = []Finding{}
			}
		}
		return found
	}
	for ; i+1 < len(args); i++ {
		value := strings.IndexByte(args[i+1], '=') + 1
		if args[i] != "--from-literal" || value == 0 {
			continue
		}
		if v, isHarmless := literal(args[i+1], span{value, len(args[i+1])}); !isHarmless {
			found[i+1] = []Finding{{Start: v.start, End: v.end}}
		}
	}
	return found
}

// HTTPie accepts -a user:password or -A bearer -a token. The auth type
// can follow the credentials, so collect the values before masking them.
type httpieAuth struct {
	pending string
	bearer  bool
	values  []httpieValue
}

type httpieValue struct {
	pos int // argument index or byte offset in the command
	span
}

func (a *httpieAuth) read(arg string, pos int) {
	flag, start := a.pending, 0
	a.pending = ""
	if flag == "" {
		switch {
		case strings.HasPrefix(arg, "-a"), strings.HasPrefix(arg, "-A"):
			flag = arg[:2]
		case arg == "--auth" || strings.HasPrefix(arg, "--auth="):
			flag = "--auth"
		case arg == "--auth-type" || strings.HasPrefix(arg, "--auth-type="):
			flag = "--auth-type"
		default:
			return
		}
		start = len(flag)
		if start == len(arg) {
			a.pending = flag
			return
		}
		if arg[start] == '=' {
			start++
		}
	}
	if flag == "-A" || flag == "--auth-type" {
		v := unquote(arg, start, len(arg))
		a.bearer = arg[v.start:v.end] == "bearer"
	} else {
		a.values = append(a.values, httpieValue{pos, span{start, len(arg)}})
	}
}

func (a *httpieAuth) hide(line string, v span, quotedFlag bool, out []Finding) []Finding {
	whole := unquote(line, v.start, v.end)
	single := quotedFlag || whole.start > v.start && line[whole.start-1] == '\''
	// Shell variables inside single quotes are literal, even when the
	// quotes surround the entire option ('--auth=$TOKEN').
	value := line[whole.start:whole.end]
	if !a.bearer {
		_, pass, _ := strings.Cut(value, ":")
		if pass == "" {
			return out // username alone or empty password
		}
		if single && pass[0] == '$' {
			return append(out, Finding{Start: whole.end - len(pass), End: whole.end})
		}
		return hideUser(line, v.start, v.end, false, out)
	}
	if single && strings.HasPrefix(value, "$") {
		return append(out, Finding{Start: whole.start, End: whole.end})
	}
	if secret, keep := literal(line, whole); !keep {
		out = append(out, Finding{Start: secret.start, End: secret.end})
	}
	return out
}

// Do not treat the value in --scheme http -a host:port as a command.
func httpieStart(line string, at int) bool {
	if at > 0 && line[at-1] == '/' {
		start := strings.LastIndexAny(line[:at], " \t|;&(\"'") + 1
		path := line[start:at]
		if !strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "./") && !strings.HasPrefix(path, "../") {
			return false // URL or image path
		}
		at = start
	}
	before := strings.TrimRight(line[:at], " \t")
	if before == "" || strings.IndexByte("$|;&>+(`", before[len(before)-1]) >= 0 {
		return true
	}
	if len(before) == at {
		// An opening quote in "http ..." is adjacent. A closing quote
		// in tool --name "x" http -a host:port is not.
		return strings.IndexByte(`\"'`, before[len(before)-1]) >= 0
	}
	before = before[max(0, len(before)-maxHarmlessLen):]
	word := before[strings.LastIndexAny(before, " \t")+1:]
	switch word {
	case "-", "run:", "sudo", "time", "env", "xargs", "RUN", "do", "then", "exec":
		return true
	}
	key, _, ok := strings.Cut(word, "=")
	return ok && len(key) > 0 && !isDigit(key[0]) && strings.Trim(key, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == ""
}

func matchHTTPie(line string, from, at int, out []Finding) ([]Finding, int) {
	if !httpieStart(line, at) {
		return out, at + 4
	}
	var auth httpieAuth
	i := at + strings.IndexAny(line[at:], " \t")
	for {
		i = skipHSpace(line, i)
		if i >= len(line) || strings.IndexByte("|;&)`#", line[i]) >= 0 {
			break
		}
		end := argumentEndUntil(line, i, "|;&)`")
		if end == i {
			break
		}
		arg := span{i, end}
		if auth.pending == "" {
			arg = unquote(line, i, end)
		}
		if line[arg.start:arg.end] == "--" {
			break
		}
		auth.read(line[arg.start:arg.end], arg.start)
		i = end
	}
	for _, v := range auth.values {
		value := span{v.pos + v.start, v.pos + v.end}
		single := v.start > 0 && v.pos > 0 && line[v.pos-1] == '\''
		out = auth.hide(line, value, single, out)
	}
	return out, i
}

// curlArguments is commandArguments for curl, whose arguments start at i.
func curlArguments(args []string, i int) map[int][]Finding {
	found := map[int][]Finding{}
	for ; i < len(args); i++ {
		option, value := curlOption(args[i])
		if option == 0 {
			continue
		}
		if value == len(args[i]) {
			if i++; i == len(args) {
				break
			}
			value = 0
		}
		var fs []Finding
		switch arg := args[i]; option {
		case 'b':
			fs, _ = cookies(arg, value, false, false, nil)
		case 't':
			if v, isHarmless := literal(arg, span{value, len(arg)}); !isHarmless {
				fs = []Finding{{Start: v.start, End: v.end}}
			}
		default:
			fs = hideUser(arg, value, len(arg), false, nil)
		}
		if len(fs) > 0 {
			found[i] = fs
		}
	}
	return found
}

// curlOption returns which option of curl that takes a secret arg is, u for a
// user, b for cookies and t for a token,
// and where its value starts in it: at its end if the next argument is the
// value.
func curlOption(arg string) (option byte, value int) {
	if strings.HasPrefix(arg, "--") {
		flag, _, glued := strings.Cut(arg, "=")
		value = len(flag)
		if glued {
			value++
		}
		switch flag {
		case "--user", "--proxy-user":
			return 'u', value
		case "--cookie":
			return 'b', value
		case "--oauth2-bearer":
			return 't', value
		}
		return 0, 0
	}
	if len(arg) < 2 || arg[0] != '-' {
		return 0, 0
	}
	for i := 1; i < len(arg); i++ {
		switch arg[i] {
		case 'u', 'U':
			return 'u', i + 1
		case 'b':
			return 'b', i + 1
		}
		if strings.IndexByte("fgiIjkLnNOpqsSvZ0123469#", arg[i]) < 0 {
			break // not a switch: the rest is its value
		}
	}
	return 0, 0
}

// hideArgument hides the argument at i, which may be in quotes.
func hideArgument(line string, i int, out []Finding) ([]Finding, int) {
	if i >= len(line) {
		return out, len(line)
	}
	var end, after int
	if k := countBackslashesForward(line, i); i+k < len(line) && (line[i+k] == '"' || line[i+k] == '\'') {
		i += k + 1
		end, after = scanQuoted(line, i, line[i-1], k)
	} else {
		end = scanUnquoted(line, i)
		after = end
	}
	v, isHarmless := literal(line, span{i, max(i, end)})
	if isHarmless {
		return out, max(after, i)
	}
	return hideTail(line, max(after, end), append(out, Finding{Start: v.start, End: v.end}))
}

// isConfigMap reports whether the command before --from-literal, if it is on the
// same line, makes a ConfigMap.
func isConfigMap(before string) bool {
	before = before[max(0, strings.LastIndex(before, "kubectl ")):]
	return strings.Contains(before, " configmap ") || strings.Contains(before, " cm ")
}

// matchFromLiteral reads kubectl create secret generic app --from-literal=name=value.
func matchFromLiteral(line string, from, at int, out []Finding) ([]Finding, int) {
	end := at + len("--from-literal")
	if end == len(line) || line[end] != '=' && line[end] != ' ' || isConfigMap(line[max(0, at-4*maxHarmlessLen):at]) {
		return out, end
	}
	start := skipHSpace(line, end+1)
	i := start
	if i < len(line) && (line[i] == '"' || line[i] == '\'') {
		i++
	}
	for i < len(line) && isNameByte(line[i]) {
		i++
	}
	if i == len(line) || line[i] != '=' {
		return out, i
	}
	if v, after, ok := quoted(line, start); ok {
		if v, isHarmless := literal(line, span{i + 1, v.end}); !isHarmless {
			out = append(out, Finding{Start: v.start, End: v.end})
		}
		return out, after
	}
	return hideArgument(line, i+1, out)
}

// matchPasswordStdin reads echo PASSWORD | docker login --password-stdin, the
// same with <<< PASSWORD at the end, and gh auth login --with-token.
func matchPasswordStdin(line string, from, at int, out []Finding) ([]Finding, int) {
	end := argumentEnd(line, at)
	if i := skipHSpace(line, end); strings.HasPrefix(line[i:], "<<<") {
		return hideArgument(line, skipHSpace(line, i+3), out)
	}
	first := max(from, at-4*maxHarmlessLen)
	pipe := strings.LastIndexByte(line[first:at], '|')
	if pipe < 0 {
		return out, end
	}
	before := line[:first+pipe]
	i := max(strings.LastIndex(before[first:], "echo "), strings.LastIndex(before[first:], "printf "))
	if i < 0 || first+i > 0 && isNameByte(line[first+i-1]) {
		return out, end
	}
	format := before[first+i] == 'p' // printf '%s' PASSWORD
	i = skipHSpace(before, argumentEnd(before, first+i))
	for i < len(before) && strings.IndexByte("|;&)`", before[i]) < 0 {
		next := argumentEnd(before, i)
		if isOption(before[i:]) {
		} else if format && strings.IndexByte(before[i:next], '%') >= 0 {
			format = false
		} else {
			var after int
			out, after = hideArgument(before, i, out)
			next = max(next, after)
		}
		i = skipHSpace(before, max(next, i+1))
	}
	return out, end
}

// matchSQLPassword reads IDENTIFIED BY 'x' and IDENTIFIED WITH plugin BY 'x'.
func matchSQLPassword(line string, from, at int, out []Finding) ([]Finding, int) {
	i := at + len("identified ")
	if eqFold(line[i:i+1], "w") {
		i = skipHSpace(line, i+len("with "))
		for i < len(line) && !isSpace(line[i]) {
			i++
		}
		i = skipHSpace(line, i)
		if len(line)-i < 3 || !eqFold(line[i:i+3], "by ") {
			return out, i
		}
	}
	i = skipHSpace(line, i+len("by "))
	if len(line)-i >= len("password ") && eqFold(line[i:i+len("password ")], "password ") {
		i = skipHSpace(line, i+len("password "))
	}
	if q := i + countBackslashesForward(line, i); q >= len(line) || line[q] != '\'' && line[q] != '"' {
		return out, i
	}
	return hideArgument(line, i, out)
}
