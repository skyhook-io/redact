package engine

import (
	"encoding/base64"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skyhook-io/redact/internal/cases"
)

func loadCases(t testing.TB) []cases.Text {
	t.Helper()
	all, err := cases.LoadText(os.DirFS("../../testdata"), "cases")
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func stream(text string) string {
	var s Stream
	var b strings.Builder
	for line := range strings.Lines(text) {
		b.WriteString(s.Text(s.Next(line)))
	}
	b.WriteString(s.Text(s.Rest()))
	return b.String()
}

// TestCases checks every case in testdata/cases. The detector a case is listed
// under has to find each secret in it exactly, even if others find it too.
func TestCases(t *testing.T) {
	for _, c := range loadCases(t) {
		t.Run(c.ID, func(t *testing.T) {
			got := Text(c.Input)
			if got != c.Want {
				t.Fatalf("got the wrong text\n  in   %q\n  got  %q\n  want %q", c.Input, got, c.Want)
			}
			if again := Text(got); again != got {
				t.Errorf("a second pass changed the text\n  first  %q\n  second %q", got, again)
			}
			if s := stream(c.Input); s != got {
				t.Errorf("line by line gave another result\n  lines %q\n  text  %q", s, got)
			}
			fs := Find(c.Input)
			if len(c.Secrets) == 0 && c.Want != c.Input && !slices.ContainsFunc(fs, func(f Finding) bool { return f.Rule == c.Detector }) {
				t.Errorf("%s found nothing itself; findings: %+v", c.Detector, fs)
			}
			for _, s := range c.Secrets {
				if !slices.ContainsFunc(fs, func(f Finding) bool {
					return f.Rule == c.Detector && f.Start == s.Start && f.End == s.End
				}) {
					t.Errorf("%s did not find %q itself; findings: %+v", c.Detector, c.Input[s.Start:s.End], fs)
				}
			}
		})
	}
}

// TestEveryDetectorHasCases makes sure a detector, and each of its anchors, is
// there for a reason.
func TestEveryDetectorHasCases(t *testing.T) {
	byID := map[string][]cases.Text{}
	for _, c := range loadCases(t) {
		byID[c.Detector] = append(byID[c.Detector], c)
	}
	for _, d := range std().detectors {
		if !slices.ContainsFunc(byID[d.id], cases.Text.Keep) {
			t.Errorf("%s needs a case of something similar that must not change", d.id)
		}
		if !slices.ContainsFunc(byID[d.id], func(c cases.Text) bool { return !c.Keep() }) {
			t.Errorf("%s needs a case of a secret", d.id)
		}
		if d.id == "named-value" {
			delete(byID, d.id)
			continue // Its anchors come from the vocabulary, which has its own test.
		}
		if len(d.anchors) > 16 || strings.HasPrefix(d.id, "azure-ad") {
			delete(byID, d.id)
			continue // They come from a class of characters, as in SK[0-9a-f].
		}
		for i, a := range d.anchors {
			with, without := newIndex([]detector{d}), d
			without.anchors = slices.Delete(slices.Clone(d.anchors), i, i+1)
			rest := newIndex([]detector{without})
			if !slices.ContainsFunc(byID[d.id], func(c cases.Text) bool {
				var b1, b2 block
				return !slices.Equal(rest.find(c.Input, &b1, nil), with.find(c.Input, &b2, nil))
			}) {
				t.Errorf("no case of %s needs the anchor %q", d.id, a)
			}
		}
		delete(byID, d.id)
	}
	for id, cs := range byID {
		t.Errorf("%d cases under %q, which is not a detector", len(cs), id)
	}
}

type hostileUnit struct{ head, body string }

var hostileRuns = []string{`\`, `(`, ` `, `"`, `a`, `%`, `=`, `-`, `,`}

// hostileCaseUnits derives hostile (head, body) units from a single text case.
// Empty units and derivations that need a marked secret when none exists are skipped.
func hostileCaseUnits(c cases.Text, size int) []hostileUnit {
	if strings.Contains(c.Input, "\n") {
		return nil
	}
	var out []hostileUnit
	add := func(head, body string) {
		if body == "" {
			return
		}
		out = append(out, hostileUnit{head, body})
	}
	if c.Keep() {
		if c.Input != "" {
			add("", c.Input+" ")
		}
		return out
	}
	if len(c.Secrets) == 0 {
		return nil
	}
	// Break off in the middle of the secret, so that it only just fails.
	s := c.Secrets[0]
	if mid := (s.Start + s.End) / 2; mid > 0 {
		add("", c.Input[:mid]+" ")
	}
	if s.End > 0 {
		add("", c.Input[:s.End-1]+"~")
	}
	if prefix := c.Input[:s.Start]; prefix != "" {
		for _, run := range hostileRuns {
			add(prefix, run)
			add(strings.Repeat(run, size), prefix)
		}
	}
	return out
}

func TestHostileCaseUnits(t *testing.T) {
	const size = 2 << 10

	t.Run("secret-only case has no empty body", func(t *testing.T) {
		cs, err := cases.ParseText("# github-token\n«gh" + "p_{{github 36}}»\n")
		if err != nil {
			t.Fatalf("ParseText: %v", err)
		}
		units := hostileCaseUnits(cs[0], size)
		if len(units) == 0 {
			t.Fatal("expected non-empty units for secret-only case")
		}
		for _, u := range units {
			if u.body == "" {
				t.Errorf("got empty body unit %+v", u)
			}
		}
	})

	t.Run("one-line block case without marks does not panic", func(t *testing.T) {
		cs, err := cases.ParseText("# named-value\n--- input\npassword=demo-value\n--- want\npassword=[REDACTED]\n--- end\n")
		if err != nil {
			t.Fatalf("ParseText: %v", err)
		}
		if cs[0].Keep() || len(cs[0].Secrets) != 0 {
			t.Fatalf("unexpected parsed case: %+v", cs[0])
		}
		if units := hostileCaseUnits(cs[0], size); len(units) != 0 {
			t.Errorf("got %d units for unmarked block case, want 0", len(units))
		}
	})

	t.Run("prefixed secret produces non-empty units", func(t *testing.T) {
		cs, err := cases.ParseText("# github-token\ntoken=«gh" + "p_{{github 36}}»\n")
		if err != nil {
			t.Fatalf("ParseText: %v", err)
		}
		units := hostileCaseUnits(cs[0], size)
		if len(units) < 2+2*len(hostileRuns) {
			t.Fatalf("got %d units, want at least %d", len(units), 2+2*len(hostileRuns))
		}
		for _, u := range units {
			if u.body == "" {
				t.Errorf("got empty body unit %+v", u)
			}
		}
	})
}

// TestHostile checks that no input makes the time grow faster than the input.
// Text 16 times as long may take about 16 times as long; if any step looked at
// the whole line for each anchor it would take 256 times as long.
func TestHostile(t *testing.T) {
	if testing.Short() {
		t.Skip("measures time")
	}
	const size = 2 << 10
	units := []string{
		`pass`, `password='`, `password="a\"b `, `\"password\":\"a `, `password='a" `, `password=a;`, `password=a,b `,
		`password=${`, `password=a.b(`, `${password:-`, `password=[`, `key=[`, `key=["`, `password:[abc] `, `password:[ `, `BUNDLE_A__B=ENC[`, "/key=" + base64.StdEncoding.EncodeToString([]byte("aaaa:"+strings.Repeat("a", 91))), `"kind": Secret `, `"kind":"Secret","data":{"a":"b"},`, `{"kind":"Secret","data":{`, `password='",`, `cookie: a;`, `curl -s`, `${a:-`, `password="a"b`, `"password":["a",`, `"password":{"value":`, `"name":"password","value":`, `--password `, `Authorization: Digest a=1,`, `authorization:[`, `://`, `://a:b`, `http://a:b`, `http://a:b@`,
		`-----BEGIN PRIVATE KEY----- aaaaa bbbbb `, `-----BEGIN PRIVATE KEY-----\n`, `name:key,value:`, `ghs_eyJ-`, "apiVersion: v1\ndata:\n", "data:\n  a: b\nkind: Secret\n", "password:\n", `DB_PASSWORD==`, `"DB_PASSWORD==ab12345c`, `'DB_PASSWORD==`, `echo a | `, `docker login `, `docker "`, `\`, `'`, `"`,
		"~key=1" + strings.Repeat("Ab", 64) + strings.Repeat("a", 150),
	}
	// Each input is head, then body over and over.
	seen := map[hostileUnit]bool{}
	var inputs []hostileUnit
	add := func(head, body string) {
		if body == "" {
			return
		}
		if in := (hostileUnit{head, body}); !seen[in] {
			seen[in] = true
			inputs = append(inputs, in)
		}
	}
	// before is what comes before a secret: each detector should cope with a
	// long run of anything after it, and with a long run before many of it.
	before := func(s string) {
		if s == "" {
			return
		}
		for _, run := range hostileRuns {
			add(s, run)
			add(strings.Repeat(run, size), s)
			add(strings.Repeat(s, size/len(s)+1), run)
			add(strings.Repeat(s+"1 ", size/len(s)+1), run)
		}
	}
	for _, u := range units {
		add("", u)
	}
	add("", "token = process.env.A || '")
	add("", "password = process.env.A ?? 'unfinished ")
	before("cookie: ")
	before("authorization: ")
	for _, d := range std().detectors {
		for i, a := range d.anchors {
			for _, end := range []string{"", " ", "=", "&", `\`, `"`, ":"} {
				add("", a+end)
			}
			if i == 0 || len(d.anchors) <= 16 {
				before(a)
			}
		}
	}
	for _, c := range loadCases(t) {
		if strings.Contains(c.Input, "\n") {
			add("", c.Input+"\n")
		}
		for _, u := range hostileCaseUnits(c, size) {
			add(u.head, u.body)
		}
	}
	add(strings.Repeat("name: password, ", size/16), "\r")
	add(strings.Repeat("DB_PASSWORD== ", size/14), " ")
	checkHostile(t, size, inputs, Text)
}

func checkHostile(t *testing.T, size int, inputs []hostileUnit, redact func(string) string) {
	const factor, limit = 16, 64
	measure := func(s string) time.Duration {
		start := time.Now()
		_ = redact(s)
		return max(time.Since(start), time.Microsecond)
	}
	const parts = 8
	for part := range parts {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			for i := part; i < len(inputs); i += parts {
				in := inputs[i]
				n := size/len(in.body) + 1
				small := in.head + strings.Repeat(in.body, n)
				large := strings.Repeat(in.head, min(len(in.head)/size*factor, factor)) + in.head + strings.Repeat(in.body, n*factor)
				// Another program can slow down one measurement, but not all of them.
				ratio := float64(limit)
				s, l := min(measure(small), measure(small), measure(small)), measure(large)
				for i := range 40 {
					if i > 8 {
						time.Sleep(5 * time.Millisecond)
					}
					if ratio = float64(l) / float64(s); ratio < limit {
						break
					}
					s, l = min(s, measure(small)), min(l, measure(large))
				}
				if ratio >= limit {
					t.Errorf("%d times as much of %.60q and %q takes %.0f times as long", factor, in.head, in.body, ratio)
				}
			}
		})
	}
}

// TestHostileToken is TestHostile for what is longer than the window of a token
// and then turns out to be none. Only with long texts does that take most of
// the time.
func TestHostileToken(t *testing.T) {
	if testing.Short() {
		t.Skip("measures time")
	}
	const size, factor, limit = 16 << 10, 16, 64
	small, large := strings.Repeat("bitpat_a-", size/9)+"(", strings.Repeat("bitpat_a-", size/9*factor)+"("
	measure := func(s string) time.Duration {
		start := time.Now()
		_ = Text(s)
		return max(time.Since(start), time.Microsecond)
	}
	s, l := measure(small), measure(large)
	for i := 0; i < 5 && l >= limit*s; i++ { // another program can slow down one of them
		s, l = min(s, measure(small)), min(l, measure(large))
	}
	if l >= limit*s {
		t.Errorf("%d times as much takes %d times as long", factor, l/s)
	}
}

// TestWindow checks that looking at the start of a long line first, which is
// there for speed, does not change what a token detector finds.
func TestWindow(t *testing.T) {
	std()
	all := loadCases(t)
	for _, d := range serviceTokens() {
		for _, c := range all {
			if c.Detector != d.id || len(c.Secrets) == 0 {
				continue
			}
			secret := c.Input[c.Secrets[0].Start:c.Secrets[0].End]
			for _, n := range []int{1, 100, 400, 470, 480, 490, 500, 510, 520, 600, 2000} {
				line := secret + strings.Repeat(secret[len(secret)-1:], n) + c.Input[c.Secrets[0].End:]
				if got, want := d.length(line, tokenWindow), d.length(line, len(line)+2); got < want || got > want && want < tokenWindow {
					t.Errorf("%s: %d more characters: found %v, without a window %v", d.id, n, got, want)
				}
			}
		}
	}
}

// TestGlued checks tokens with something stuck to them: what cannot be anything
// else is hidden to the end of the word, and what can be is left alone.
func TestGlued(t *testing.T) {
	std()
	all := loadCases(t)
	for _, d := range serviceTokens() {
		x := newIndex([]detector{{id: d.id, anchors: d.anchors, match: d.match}})
		for _, c := range all {
			if c.Detector != d.id || len(c.Secrets) != 1 {
				continue
			}
			secret := c.Input[c.Secrets[0].Start:c.Secrets[0].End]
			var b block
			got := (Rules{}).render("my"+secret+"Ab1", x.find("my"+secret+"Ab1", &b, nil))
			if want := "my" + Marker; !(d.common || d.mixed) && !d.ending && got != want {
				t.Errorf("%s: got %q, want %q", d.id, got, want)
			}
			if ((d.common || d.mixed) || d.ending) && strings.Contains(got, Marker) {
				t.Errorf("%s: %q was found in a word", d.id, secret)
			}
		}
	}
}

func TestForeignPasswords(t *testing.T) {
	const secret = "hunter2go"
	for _, w := range foreignPasswords {
		in := w + ": " + secret
		want := w + ": " + Marker
		if got := Text(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
		fs := Find(in)
		if !slices.ContainsFunc(fs, func(f Finding) bool {
			return f.Rule == "foreign-name" && f.Start == len(w)+2 && f.End == len(in)
		}) {
			t.Errorf("%q: foreign-name did not find %q; findings: %+v", in, secret, fs)
		}
	}
}

func TestMarkdownPasswordLength(t *testing.T) {
	const label = "**Password:** "
	for _, size := range []int{5, 6, maxHarmlessLen, maxHarmlessLen + 1} {
		input := label + "A1" + strings.Repeat("b", size-2)
		want := input
		if size >= 6 && size <= maxHarmlessLen {
			want = label + Marker
		}
		if got := Text(input); got != want {
			t.Errorf("size %d: got %q, want %q", size, got, want)
		}
	}
}

func TestMarkdownPasswordCRLF(t *testing.T) {
	const input = "**Password:** hunter2\r\nPassword: **hunter2**\r\n"
	const want = "**Password:** [REDACTED]\r\nPassword: **[REDACTED]**\r\n"
	if Text(input) != want || stream(input) != want {
		t.Fatal("expected masked passwords with CRLF preserved")
	}
}

// TestNoAllocs checks that text without secrets costs no memory, even if it
// has words that look like the start of one.
func TestNoAllocs(t *testing.T) {
	for _, s := range []string{
		"2026-01-01T12:00:00Z INFO request completed status=200 latency=12ms path=/v1/healthz",
		`{"level":"info","msg":"started","name":"checkout","value":"ready"}`,
		`{"env":[{"name":"LOG_LEVEL","value":"info"},{"name":"CACHE_KEY_PREFIX","value":"v2"}]}`,
		"eyJheader.eyJpayload.sig expected -----BEGIN PRIVATE KEY----- at the start",
		`**Password:** choice\u0026option`, "**Password:** sha256", "Password: **12chars**",
		"**Password:** [REDACTED-0123456789abcdef]",
		"secretName=app-tls token: expired max_tokens=4096 Authorization: required",
		"uses bearer authentication-mechanism for API calls to http://host:8080/x@y",
	} {
		if n := testing.AllocsPerRun(50, func() {
			if Text(s) != s {
				t.Errorf("%q changed to %q", s, Text(s))
			}
		}); n != 0 {
			t.Errorf("%q: %v allocations", s, n)
		}
	}
}

func FuzzText(f *testing.F) {
	for _, c := range loadCases(f) {
		f.Add(c.Input)
	}
	f.Fuzz(checkText)
}

// TestMix does what FuzzText does with words that mean something to the
// detectors, put together at random.
func TestMix(t *testing.T) {
	words := []string{
		"\n", "\r\n", "\t", " ", " ", " ", "  ", `\`, `\n`, `\"`, `"`, `"`, "'", "`", "/", "-", "--", "=", "=", ": ", ":", ",", ";", "&", "|", "#",
		"{", "}", "[", "]", "(", ")", "<", ">", "$", "${", "@", "%", "?", "abc", "abc123", "x", "hunter2", "Kx81mQzv72LpTr9d", "1234", "[REDACTED]",
		"password", "PASSWORD", "passwd", "pwd", "pass", "token", "secret", "key", "api_key", "auth", "name: ", "- name: ", "value: ", `"name":"`, `","value":"`,
		"Authorization: ", "Basic ", "Bearer ", "Digest ", "Cookie: ", "Set-Cookie: ", "curl ", " -u ", " -p ", " -p", " --user ", " --password ", "mysql ", "docker login ",
		"https://", "postgres://", "u:p@", "@tcp(", "?sig=", "apiVersion: v1\n", "  - apiVersion: v1\n", "items:\n", "metadata:\n", "password:\n", "${A:-", "kind: Secret", "\"kind\":\"Secret\"", "data:", "stringData:\n", "\n  ", "|\n", ">-\n",
		"-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", "eyJhbGciOiJIUzI1NiJ9", ".", "identified by ", "Private-Lines: 1\n",
	}
	random := rand.New(rand.NewPCG(1, 2))
	for range 100_000 {
		var b strings.Builder
		for range 2 + random.IntN(16) {
			b.WriteString(words[random.IntN(len(words))])
		}
		if checkText(t, b.String()); t.Failed() {
			return
		}
	}
}

// checkText checks what must be true for any text.
func checkText(t *testing.T, s string) {
	out := Text(s)
	if lines := stream(s); lines != out {
		t.Errorf("line by line gave another result\n  in    %q\n  lines %q\n  text  %q", s, lines, out)
	}
	for _, f := range Find(s) {
		if f.Start < 0 || f.Start >= f.End || f.End > len(s) {
			t.Errorf("%q: bad finding %+v", s, f)
		}
	}
}

func TestReferenceLength(t *testing.T) {
	for _, tc := range []struct{ line, ref string }{
		{"const apiKey = process.env.TOKEN;", "process.env.TOKEN"},
		{"$api_key = $this->api_key;", "$this->api_key"},
	} {
		for _, size := range []int{maxHarmlessLen - 1, maxHarmlessLen, maxHarmlessLen + 1} {
			in := strings.Repeat(" ", size-len(tc.line)) + tc.line
			want := in
			if size > maxHarmlessLen {
				want = strings.Replace(in, tc.ref, Marker, 1)
			}
			if Text(in) != want || stream(in) != want {
				t.Errorf("unexpected redaction of %s at %d bytes", tc.ref, size)
			}
		}
	}
}

func TestFallbackBoundaries(t *testing.T) {
	const prefix = "const apiKey = "
	const lookup = "process.env.API_KEY || "
	for _, expr := range []string{lookup, "readKey() ?? "} {
		for _, width := range []int{127, 128, 129, 255, 256, 257} {
			start := prefix + expr + strings.Repeat(" ", width-len(expr)-1) + "'"
			value := strings.Repeat("blueSky41", 1024)
			in, want := start+value+"'", start+Marker+"'"
			if width > maxHarmlessLen {
				want = in
			}
			if Text(in) != want || stream(in) != want {
				t.Errorf("wrong fallback after %q at byte %d", expr, width)
			}
		}
	}
	// The inner token= also protects the concatenated string.
	in := prefix + lookup + "'token=' + 'Abc12345xyz'"
	if got := Text(in); strings.Contains(got, "Abc12345xyz") || strings.Contains(got, "token=") || !strings.HasPrefix(got, prefix+lookup) {
		t.Errorf("nested finding lost: %q", got)
	}
}

func TestCallDeclarationRules(t *testing.T) {
	const in = "const token = await fetchToken() || 'demo-9876';"
	const want = "const token = await fetchToken() || '[REDACTED]';"
	const forced = "const token = [REDACTED] fetchToken() || '[REDACTED]';"
	known, err := Rules{}.WithSecrets("await")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []Rules{
		known,
		customRules(t, Config{Fields: []string{"token"}}),
		customRules(t, Config{Patterns: map[string]string{"force": "await"}}),
	} {
		if got := r.Text(in); got != forced {
			t.Errorf("explicit rule lost: %q", got)
		}
	}
	keyword := strings.Index(in, "await")
	for _, padding := range []int{0, maxHarmlessLen - len(in), maxHarmlessLen - keyword, maxHarmlessLen - keyword + 1} {
		pad := strings.Repeat(" ", padding)
		expected := want
		if len(pad)+keyword > maxHarmlessLen {
			expected = forced
		}
		if got := Text(pad + in); got != pad+expected || Text(got) != got {
			t.Errorf("padding %d: %q", padding, got)
		}
	}
}

// A generated credential following a scheme is masked independently of
// the scheme. A distant parenthesis must not turn it into a call.
func TestLongCallLookalike(t *testing.T) {
	value := strings.Repeat("Az8x3qQ2", 16)
	for _, keyword := range []string{"new", "await"} {
		in := "const apiKey = " + keyword + " " + value + "()"
		if got := Text(in); strings.Contains(got, value) {
			t.Errorf("unmasked credential after %q", keyword)
		}
	}
}

func TestQuotedShellBoundaries(t *testing.T) {
	const expr = `DB_PASSWORD="${DB_PASSWORD:-"${BACKUP:-x}"}"`
	for _, width := range []int{maxHarmlessLen - idSize, maxHarmlessLen - 1, maxHarmlessLen} {
		in := strings.Repeat(" ", width-len(expr)) + expr
		if got := Text(in); strings.Contains(got, ":-x") || Text(got) != got || stream(in) != got {
			t.Errorf("width %d: %q", width, got)
		}
	}
	for _, in := range []string{
		`DB_PASSWORD="$(echo "hunter2")"`,
		`DB_PASSWORD="$(mysql --password="hunter2")"`,
		`DB_PASSWORD="$(cat "$FILE")" password=hunter2`,
	} {
		if got := Text(in); strings.Contains(got, "hunter2") {
			t.Errorf("exposed literal in %q", got)
		}
	}
}
