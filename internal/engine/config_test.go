package engine

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

func customRules(t testing.TB, c Config) Rules {
	t.Helper()
	r, err := Compile(c, false)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCustomRules(t *testing.T) {
	r := customRules(t, Config{Fields: []string{"X-Acme-Auth", "internal_ref", "token", "pin", "billingCredential", "Acme-Auth"}, Patterns: map[string]string{"acme": `acme_(live|test)_[a-z0-9]{3,}`, "int": `INT-[a-f0-9]+\b`}})
	for _, tc := range []struct{ in, want string }{
		{"-internal_ref=old --internal_ref=abc foo-internal_ref=yes", "-internal_ref=[REDACTED] --internal_ref=[REDACTED] foo-internal_ref=yes"},
		{`~ internal_ref = (known after apply) -> "new"`, `~ internal_ref = (known after apply) -> "[REDACTED]"`},
		{`~ internal_ref = "old" -> (known after apply)`, `~ internal_ref = "[REDACTED]" -> (known after apply)`},
		{`~ internal_ref = (sensitive value) -> "new"`, `~ internal_ref = (sensitive value) -> "[REDACTED]"`},
		{`msg="` + strings.Repeat("a", 8192) + `" X-Acme-Auth: HMAC key="id", sig="SECRET"`, `msg="` + strings.Repeat("a", 8192) + `" X-Acme-Auth: [REDACTED]`},
		{`~ internal_ref = "old" -> "new"`, `~ internal_ref = "[REDACTED]" -> "[REDACTED]"`},
		{`+ internal_ref = null -> "new"`, `+ internal_ref = null -> "[REDACTED]"`},
		{`internal_ref=null`, `internal_ref=[REDACTED]`},
		{`internal_ref = ""  ->   "new" next=ok`, `internal_ref = ""  ->   "[REDACTED]" next=ok`},
		{`internal_ref = "old" -> null`, `internal_ref = "[REDACTED]" -> null`},
		{`internal_ref = ["old"] -> ["new"]`, `internal_ref = [REDACTED] -> [REDACTED]`},
		{`msg="X-Acme-Auth" X-Acme-Auth: HMAC key="id", sig="SECRET"`, `msg="X-Acme-Auth" X-Acme-Auth: [REDACTED]`},
		{`msg="X-Acme-Auth denied" X-Acme-Auth: HMAC key="id", sig="SECRET"`, `msg="X-Acme-Auth denied" X-Acme-Auth: [REDACTED]`},
		{`{"msg":"X-Acme-Auth missing; X-Acme-Auth: tok","status":401}`, `{"msg":"X-Acme-Auth missing; X-Acme-Auth: [REDACTED]","status":401}`},
		{`{"msg":"X-Acme-Auth bad","other":"X-Acme-Auth: tok","status":401}`, `{"msg":"X-Acme-Auth bad","other":"X-Acme-Auth: [REDACTED]","status":401}`},
		{`{"a":"Acme-Auth: a","b":"X-Acme-Auth: b","status":401}`, `{"a":"Acme-Auth: [REDACTED]","b":"X-Acme-Auth: [REDACTED]","status":401}`},
		{`{"name":"internal_ref","oldValue":{"pin":"abc"},"newValue":"b"}`, `{"name":"internal_ref","oldValue":{"pin":"[REDACTED]"},"newValue":"[REDACTED]"}`},
		{`{"name":"internal_ref","oldValue":{"internal_ref":"abc"},"newValue":"b"}`, `{"name":"internal_ref","oldValue":{"internal_ref":"[REDACTED]"},"newValue":"[REDACTED]"}`},
		{`{"name":"internal_ref","oldValue":[{"INTERNAL_REF":"abc"}],"newValue":"b"}`, `{"name":"internal_ref","oldValue":[{"INTERNAL_REF":"[REDACTED]"}],"newValue":"[REDACTED]"}`},
		{`"internal_ref": [Custom abc, beta]`, `"internal_ref": [[REDACTED], [REDACTED]]`},
		{`{"msg":"internal_ref = (known after apply)"}`, `{"msg":"internal_ref = (known after apply)"}`},
		{`{
  "name": "internal_ref",
  "oldValue": ["a","b"],
  "newValue": "secret"
}`, `{
  "name": "internal_ref",
  "oldValue": ["[REDACTED]","[REDACTED]"],
  "newValue": "[REDACTED]"
}`},
		{`{
  "name": "internal_ref",
  "oldValue": {"value":"a"},
  "newValue": "secret"
}`, `{
  "name": "internal_ref",
  "oldValue": {"value":"[REDACTED]"},
  "newValue": "[REDACTED]"
}`},
		{`"internal_ref": [alpha, beta]`, `"internal_ref": [[REDACTED], [REDACTED]]`},
		{`internal_ref = (sensitive value)extra`, `internal_ref = [REDACTED]`},
		{`{"name":"internal_ref","oldValue":"a","newValue":"b"}`, `{"name":"internal_ref","oldValue":"[REDACTED]","newValue":"[REDACTED]"}`},
		{`msg="denied" X-Acme-Auth: HMAC key="id", sig="SECRET"`, `msg="denied" X-Acme-Auth: [REDACTED]`},
		{`msg='denied' X-Acme-Auth: HMAC key='id', sig='SECRET'`, `msg='denied' X-Acme-Auth: [REDACTED]`},
		{`{"msg":"can't X-Acme-Auth: abc","status":401}`, `{"msg":"can't X-Acme-Auth: [REDACTED]","status":401}`},
		{`{"msg":"\"hi\" X-Acme-Auth: abc","status":401}`, `{"msg":"\"hi\" X-Acme-Auth: [REDACTED]","status":401}`},
		{`{"name":"internal_ref","value":["a","b",123,false]}`, `{"name":"internal_ref","value":["[REDACTED]","[REDACTED]","[REDACTED]",false]}`},
		{`{"name":"internal_ref","value":{"meta":{"value":"public"},"label":"}","value":"word"}}`, `{"name":"internal_ref","value":{"meta":{"value":"public"},"label":"}","value":"[REDACTED]"}}`},
		{`{"pin":[{"pin":"nested"},"outer"]}`, `{"pin":[{"pin":"[REDACTED]"},"[REDACTED]"]}`},
		{`{"name":"internal_ref","value":[{"label":"public"},"word",["public"],2]}`, `{"name":"internal_ref","value":[{"label":"public"},"[REDACTED]",["public"],"[REDACTED]"]}`},
		{`{"key":"internal_ref","value":{"type":"public","value":"word"}}`, `{"key":"internal_ref","value":{"type":"public","value":"[REDACTED]"}}`},
		{`{"name":"internal_ref","value":{"label":"public"}}`, `{"name":"internal_ref","value":{"label":"public"}}`},
		{`{"internal_ref":{"value":["one","two"]}}`, `{"internal_ref":{"value":["[REDACTED]","[REDACTED]"]}}`},
		{"- name: internal_ref\n  value: [one, two]", "- name: internal_ref\n  value: [[REDACTED], [REDACTED]]"},
		{"> X-Acme-Auth: Custom abc", "> X-Acme-Auth: [REDACTED]"},
		{"curl -H 'X-Acme-Auth: Custom abc' example.com", "curl -H 'X-Acme-Auth: [REDACTED]' example.com"},
		{`{"msg":"denied X-Acme-Auth:","status":401}`, `{"msg":"denied X-Acme-Auth:","status":401}`},
		{`{"msg":"denied X-Acme-Auth: Custom \"abc\"","status":401}`, `{"msg":"denied X-Acme-Auth: [REDACTED]","status":401}`},
		{`{"internal_ref": [ 123 , 234 ]}`, `{"internal_ref": [ "[REDACTED]" , "[REDACTED]" ]}`},
		{`> X-Acme-Auth: HMAC key="id", sig="SECRET"`, `> X-Acme-Auth: [REDACTED]`},
		{`curl -H 'Acme-Auth: HMAC key="id", sig="SECRET"' url`, `curl -H 'Acme-Auth: [REDACTED]' url`},
		{`internal_ref = ["one", "two"] next=public`, `internal_ref = [REDACTED] next=public`},
		{`internal_ref = {"k": "v}", "nested": [123]} next=public`, `internal_ref = [REDACTED] next=public`},
		{`"X-Acme-Auth": Custom abc`, `"X-Acme-Auth": [REDACTED]`},
		{"{ \"name\": \"internal_ref\",\n  \"value\": \"x\" }", "{ \"name\": \"internal_ref\",\n  \"value\": \"[REDACTED]\" }"},
		{"denied Acme-Auth: Custom abc", "denied Acme-Auth: [REDACTED]"},
		{"X-Acme-Auth: [Custom abc]", "X-Acme-Auth: [[REDACTED]]"},
		{"internal_ref: [one two , three]", "internal_ref: [[REDACTED] , [REDACTED]]"},
		{`{"msg":"failed\nX-Acme-Auth: abc","status":401}`, `{"msg":"failed\nX-Acme-Auth: [REDACTED]","status":401}`},
		{`{"msg":"denied X-Acme-Auth: abc","status":401}`, `{"msg":"denied X-Acme-Auth: [REDACTED]","status":401}`},
		{`\tinternal_ref=abc \u0026pin=123 %26pin=456 a.pin=7 other-pin=8`, `\tinternal_ref=[REDACTED] \u0026pin=[REDACTED] %26pin=[REDACTED] a.pin=7 other-pin=8`},
		{strings.Repeat(`\"pin: \"x\" `, 2048), strings.Repeat(`\"pin: \"[REDACTED]\" `, 2048)},
		{"internal_ref={SSHA}abc", "internal_ref=[REDACTED]"},
		{"'internal_ref' => 'abc'", "'internal_ref' => '[REDACTED]'"},
		{"internal_ref:\n  type: string\n  value: x", "internal_ref:\n  type: string\n  value: [REDACTED]"},
		{"internal_ref: !!binary |\n  abc\n  def", "internal_ref: !!binary |\n  [REDACTED]\n  [REDACTED]"},
		{"internal_ref: \"first\n  second\"", "internal_ref: \"[REDACTED]\n  [REDACTED]\""},
		{"internal_ref:\n  - one\n  - two", "internal_ref:\n  - [REDACTED]\n  - [REDACTED]"},
		{`{"internal_ref":["a","b",2,null,false]}`, `{"internal_ref":["[REDACTED]","[REDACTED]","[REDACTED]",null,false]}`},
		{"msg=hello InTerNal_Ref=ok other=public", "msg=hello InTerNal_Ref=[REDACTED] other=public"},
		{"X-Acme-Auth: Custom abc def", "X-Acme-Auth: [REDACTED]"},
		{"xinternal_ref=hello internal_ref_id=123 spin=1 pin.enabled=yes", "xinternal_ref=hello internal_ref_id=123 spin=1 pin.enabled=yes"},
		{"pin=6 pin='a b' pin=\"\" pin=[REDACTED]", "pin=[REDACTED] pin='[REDACTED]' pin=\"\" pin=[REDACTED]"},
		{`{"pin":1234,"internal_ref":null,"billingCredential":false}`, `{"pin":"[REDACTED]","internal_ref":null,"billingCredential":false}`},
		{`{"name":"internal_ref","value":"false"}`, `{"name":"internal_ref","value":"[REDACTED]"}`},
		{`{\"internal_ref\":\"one two\"}`, `{\"internal_ref\":\"[REDACTED]\"}`},
		{"- name: X-Acme-Auth\n  value: abc\n- name: OTHER\n  value: ok", "- name: X-Acme-Auth\n  value: [REDACTED]\n- name: OTHER\n  value: ok"},
		{"- name: internal_ref\n  value: |\n    a\n    b\nother: ok", "- name: internal_ref\n  value: |\n    [REDACTED]\n    [REDACTED]\nother: ok"},
		{"internal_ref: |\n  line 1\n  internal_ref:\n  line 3\nnext: ok", "internal_ref: |\n  [REDACTED]\n  [REDACTED]\n  [REDACTED]\nnext: ok"},
		{"token:\n  ok\nvalue: public", "token:\n  [REDACTED]\nvalue: public"},
		{"internal_ref: >-\n  ok\nnext: no", "internal_ref: >-\n  [REDACTED]\nnext: no"},
		{"acme_live_abc acme_test_123 INT-0123 INT-0123X acme_test_1", "[REDACTED] [REDACTED] [REDACTED] INT-0123X acme_test_1"},
		{"acme_test_" + strings.Repeat("a", 16384) + "!", "[REDACTED]!"},
		{"prefix acme_\x1b[31mlive_abc\x1b[0m end", "prefix [REDACTED]\x1b[0m end"},
		{"internal_ref: ok\r\npassword=hunter2\r\n", "internal_ref: [REDACTED]\r\npassword=[REDACTED]\r\n"},
	} {
		if got := r.Text(tc.in); got != tc.want {
			t.Errorf("%.100q => %.100q, want %.100q", tc.in, got, tc.want)
		}
		if got := r.Text(tc.want); got != tc.want {
			t.Errorf("second pass: %q => %q", tc.want, got)
		}
	}
}

func FuzzCustomText(f *testing.F) {
	r := customRules(f, Config{Fields: []string{"pin", "token", "internal_ref", "key", "data", "name"}, Patterns: map[string]string{"acme": "acme_[a-z]+"}})
	for _, s := range []string{"pin: [1, two]", "name: internal_ref\nvalue: |\n  abc", "token: acme_test", "data: {}", "pin: \"hello\n  world\""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := r.Text(s)
		fs := r.Find(s)
		if got != r.render(s, fs) {
			t.Errorf("inconsistent findings for %q", s)
		}
	})
}

func TestCustomLineEndings(t *testing.T) {
	r := customRules(t, Config{Patterns: map[string]string{"end": `acme_[a-z0-9]+$`, "rest": `rest_.+`}})
	if got := r.Text("acme_1234\r\nrest_something\r\n"); got != "[REDACTED]\r\n[REDACTED]\r\n" {
		t.Fatal(got)
	}
}

func TestCustomConfig(t *testing.T) {
	for _, s := range []string{"", "[", "[0-9]{32}", "ab.+", "(?i)acme_.+", "abc|xy", "abc\n", "RED", "abc" + strings.Repeat("a", 1024)} {
		if _, err := Compile(Config{Patterns: map[string]string{"id": s}}, false); err == nil {
			t.Errorf("accepted %.30q", s)
		}
	}
	for _, s := range []string{"", "aa", "Aaa", "☃", "abc.", "a:b", "...", "-a b"} {
		if _, err := Compile(Config{Fields: []string{"aaa", s}}, false); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	c := benchConfig(maxRules)
	if len(builtins())+maxRules > maxDetectors {
		t.Fatal("custom detector budget exhausted")
	}
	customRules(t, c)
	c.Fields = append(c.Fields, "extra")
	if _, err := Compile(c, false); err == nil {
		t.Fatal("accepted too many rules")
	}
}

func TestCustomKeepsBuiltins(t *testing.T) {
	r := customRules(t, Config{Fields: []string{"token", "password", "internal_ref", "data", "key"}, Patterns: map[string]string{"acme": "acme_[a-z]+"}})
	for _, c := range loadCases(t) {
		got := r.Find(c.Input)
		for _, want := range Find(c.Input) {
			covered := false
			for _, f := range got {
				if f.Start <= want.Start && f.End >= want.End {
					covered = true
					break
				}
			}
			if !covered {
				t.Fatalf("%q lost %v, have %v", c.Input, want, got)
			}
		}
	}
}

func TestCustomForms(t *testing.T) {
	r := customRules(t, Config{Fields: []string{"pin", "internal_ref", "X-Acme-Auth"}})
	in := map[string]any{"pin": map[string]any{"name": "label", "type": "string", "value": "private1"}, "X-Acme-Auth": []any{"private2", "private3", map[string]any{"other": "public"}}, "env": []any{map[string]any{"name": "internal_ref", "value": "private4"}}}
	obj, err := r.Object(in)
	if err != nil {
		t.Fatal(err)
	}
	var hidden []string
	compareLeaves(in, obj, &hidden)
	if len(hidden) != 4 {
		t.Fatalf("hidden %v", hidden)
	}
	for form, raw := range forms(t, in) {
		out := r.Text(raw)
		if strings.Contains(out, "private") || strings.Count(out, Marker) != 4 || !strings.Contains(out, "string") || !strings.Contains(out, "public") || !strings.Contains(out, "label") {
			t.Errorf("%s: %s", form, out)
		}
	}
}

func TestCustomPairContainers(t *testing.T) {
	r := customRules(t, Config{Fields: []string{"internal_ref"}})
	for _, value := range []any{"after", []any{"one", "two", 3, nil}, map[string]any{"label": "public", "value": "hidden"}, map[string]any{"value": []any{"a", "b"}}} {
		for _, in := range []map[string]any{
			{"name": "internal_ref", "value": value},
			{"name": "internal_ref", "oldValue": "before", "newValue": value},
		} {
			obj, err := r.Object(in)
			if err != nil {
				t.Fatal(err)
			}
			for _, indent := range []string{"", "  "} {
				src, err := Encode(in, indent)
				if err != nil {
					t.Fatal(err)
				}
				dst, err := Encode(obj, indent)
				if err != nil {
					t.Fatal(err)
				}
				raw, want := string(src), string(dst)
				if got := r.Text(raw); got != want {
					t.Errorf("%s: got %s, want %s", raw, got, want)
				}
				stream := Stream{Rules: r}
				var b strings.Builder
				for line := range strings.Lines(raw) {
					b.WriteString(stream.Text(stream.Next(line)))
				}
				b.WriteString(stream.Text(stream.Rest()))
				if b.String() != want {
					t.Errorf("stream %s: got %s, want %s", raw, b.String(), want)
				}
			}
		}
	}
}

func TestCustomTemplate(t *testing.T) {
	r := customRules(t, Config{Patterns: map[string]string{"acme": "acme_[a-z]+"}})
	obj := map[string]any{"kind": "Secret", "apiVersion": "v1", "stringData": map[string]string{"private": "${acme_example}", "other": "${OTHER}"}}
	out, err := r.Object(obj)
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)["stringData"].(map[string]string)
	if m["private"] != Marker || m["other"] != "${OTHER}" {
		t.Fatalf("got %v", m)
	}
}

func TestCustomMixedPair(t *testing.T) {
	r := customRules(t, Config{Fields: []string{"internal_ref"}})
	for _, in := range []any{
		map[string]any{"Name": "internal_ref", "value": "abc"},
		map[string]any{"Name": "/prod/internal_ref", "Value": "abc"},
		map[string]any{"name": "internal_ref", "originalValue": "abc", "newValue": "abc"},
		map[string]string{"key": "/prod/INTERNAL_REF", "newValue": "abc", "attribute_value": "abc"},
		map[string]string{"kEy": "INTERNAL_REF", "VaLuE": "abc"},
	} {
		obj, err := r.Object(in)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Encode(obj, "")
		if err != nil || strings.Contains(string(raw), "abc") || !strings.Contains(string(raw), Marker) {
			t.Errorf("got %s, %v", raw, err)
		}
	}
}

func TestCustomObject(t *testing.T) {
	r := customRules(t, Config{Fields: []string{"pin", "internal_ref", "secretKey"}, Patterns: map[string]string{"acme": "acme_[a-z]+"}})
	in := map[string]any{
		"pin":          []any{3, true, false, nil, "", "a", Marker, map[string]any{"other": "public"}},
		"nested":       map[string]string{"name": "INTERNAL_REF", "value": "false"},
		"header":       map[string]any{"pin": []string{"ok", "yes"}},
		"internal_ref": map[string]any{"value": "foo", "type": "string"},
		"remoteRef":    map[string]any{}, "secretKey": "abc",
		"raw": `{"value":"acme_test"}`,
	}
	out, err := r.Object(in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Encode(out, "")
	if err != nil {
		t.Fatal(err)
	}
	want := `{"header":{"pin":["[REDACTED]","[REDACTED]"]},"internal_ref":{"type":"string","value":"[REDACTED]"},"nested":{"name":"INTERNAL_REF","value":"[REDACTED]"},"pin":["[REDACTED]",true,false,null,"","[REDACTED]","[REDACTED]",{"other":"public"}],"raw":"{\"value\":\"[REDACTED]\"}","remoteRef":{},"secretKey":"[REDACTED]"}`
	if string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if fs, err := r.FindObject(in); err != nil || len(fs) != 8 {
		t.Fatalf("find: %v %v", fs, err)
	}
	if fs, err := r.FindObject(out); err != nil || len(fs) != 0 {
		t.Fatalf("second pass: %v %v", fs, err)
	}
}

func benchConfig(n int) Config {
	c := Config{Patterns: map[string]string{}}
	for i := range n {
		if i%2 == 0 {
			c.Fields = append(c.Fields, fmt.Sprintf("X-Internal-%d-Auth", i))
		} else {
			c.Patterns[fmt.Sprintf("team%d", i)] = fmt.Sprintf("acme%d_[A-Za-z0-9]{8,}", i)
		}
	}
	return c
}

func TestCustomPairResume(t *testing.T) {
	r := customRules(t, Config{Fields: []string{"pin"}})
	// A malformed list must not report the same tail for every name.
	const count = 128
	for _, unit := range []string{`name:pin,value:"x",value:[`, `"pin" :[{}, `} {
		if got := len(r.Find(strings.Repeat(unit, count))); got > 2*count {
			t.Errorf("%q repeated %d times produced %d findings", unit, count, got)
		}
	}
}

func TestCustomHostile(t *testing.T) {
	if testing.Short() {
		t.Skip("measures time")
	}
	r := customRules(t, Config{Fields: []string{"pin"}, Patterns: map[string]string{"acme": "acme_[a-z]{8,}"}})
	checkHostile(t, 2<<10, []hostileUnit{
		{"", `\"pin: \"x\" `}, {"", "pin: [abc] "}, {"", "pin=[{"}, {"", "pin="},
		{"", `name:pin,value:"x",value:[`},
		{"", `name:pin,value:{},value:[`},
		{"", `name:pin,value:{"pin":"x"},value:[`},
		{"", `"pin" :[{}, `}, {"", `"pin" :[{}, "x", `},
		{"", `{"pin":[`}, {"", `"pin":{"value":`}, {"", `msg="ok" pin: abc `},
		{"", "acme_a "}, {"", "acme_abcdefgh "}, {"pin: ", "acme_!"}, {"", "name: pin\nvalue: abc\n"},
	}, r.Text)
}

func BenchmarkCustom(b *testing.B) {
	rng := rand.New(rand.NewPCG(1, 2))
	var logs strings.Builder
	for logs.Len() < 64<<10 {
		logs.WriteString(genLogLine(rng))
		logs.WriteByte('\n')
	}
	for _, n := range []int{0, 1, 10, 50} {
		r := customRules(b, benchConfig(n))
		for _, tc := range []struct{ name, s string }{
			{"logs", logs.String()[:64<<10]},
			{"miss", strings.Repeat("acme1_! X-Internal-0-Auth-info ", 256)},
			{"match", "acme1_aBCd123456 X-Internal-0-Auth=short"},
		} {
			b.Run(fmt.Sprintf("%s/%d", tc.name, n), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(tc.s)))
				for b.Loop() {
					r.Text(tc.s)
				}
			})
		}
	}
}

func TestPublicValuesRespectExplicitRules(t *testing.T) {
	for name, v := range map[string]string{
		"masked_token": "********aK23",
		"stripeKey":    "pk_test_" + strings.Repeat("Ab9x", 6),
		"example":      "AKIAIOSFODNN7EXAMPLE",
	} {
		in := map[string]any{name: v}
		got, err := Object(in)
		if err != nil || got.(map[string]any)[name] != v {
			t.Errorf("public %s: %v, %v", name, got, err)
		}
		secret, err := Object(map[string]any{"kind": "Secret", "stringData": in})
		if err != nil || strings.Contains(fmt.Sprint(secret), v) {
			t.Errorf("Secret %s: %v, %v", name, secret, err)
		}
		known, err := Rules{}.WithSecrets(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range []Rules{known, customRules(t, Config{Fields: []string{name}})} {
			if s := r.Text(name + "=" + v); s != name+"="+Marker {
				t.Errorf("text: %s", s)
			}
			if o, err := r.Object(in); err != nil || o.(map[string]any)[name] != Marker {
				t.Errorf("%s: %v, %v", name, o, err)
			}
		}
	}
}
