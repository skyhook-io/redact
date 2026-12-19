package grade

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestGradeTextBadTools(t *testing.T) {
	longSecret := "sec_" + strings.Repeat("aB3d", 5) // 24 chars
	shortSecret := "h9xQ7p2k"                        // 8 chars (threshold = 2)
	input := "user=alice password=" + longSecret + " pin=" + shortSecret + " ok=true"
	s1 := strings.Index(input, longSecret)
	s2 := strings.Index(input, shortSecret)
	spans := []Span{
		{Start: s1, End: s1 + len(longSecret)},
		{Start: s2, End: s2 + len(shortSecret)},
	}

	t.Run("perfect", func(t *testing.T) {
		out := strings.ReplaceAll(strings.ReplaceAll(input, longSecret, "[REDACTED]"), shortSecret, "[REDACTED]")
		got := GradeText(input, spans, out, nil)
		if got.Failed() {
			t.Fatalf("perfect tool marked failed: %+v", got)
		}
		if got.TextLost() != 0 {
			t.Errorf("TextLost = %v, want 0", got.TextLost())
		}
		for i, sg := range got.Secrets {
			if sg.Status != StatusHidden || !sg.HasName || !sg.NameKept {
				t.Errorf("secret %d = %+v, want hidden with name kept", i, sg)
			}
		}
	})

	t.Run("changes nothing", func(t *testing.T) {
		got := GradeText(input, spans, input, nil)
		if !got.Failed() {
			t.Fatal("unchanged output must fail")
		}
		if got.TextLost() != 0 {
			t.Errorf("TextLost = %v, want 0", got.TextLost())
		}
		for i, sg := range got.Secrets {
			if sg.Status != StatusShown {
				t.Errorf("secret %d status = %v, want shown", i, sg.Status)
			}
		}
	})

	t.Run("returns nothing", func(t *testing.T) {
		got := GradeText(input, spans, "", nil)
		if got.TextLost() != 1.0 {
			t.Errorf("TextLost = %v, want 1.0", got.TextLost())
		}
		for i, sg := range got.Secrets {
			if sg.NameKept {
				t.Errorf("secret %d NameKept = true on empty output", i)
			}
		}
		keepRes := GradeText("harmless log line", nil, "", nil)
		if !keepRes.Changed || keepRes.Unchanged {
			t.Errorf("empty output on keep case = %+v, want Changed", keepRes)
		}
	})

	t.Run("masks everything", func(t *testing.T) {
		got := GradeText(input, spans, "[REDACTED]", nil)
		if got.TextLost() != 1.0 {
			t.Errorf("TextLost = %v, want 1.0", got.TextLost())
		}
		for i, sg := range got.Secrets {
			if sg.NameKept {
				t.Errorf("secret %d NameKept = true when everything masked", i)
			}
		}
		keepRes := GradeText("harmless log line", nil, "[REDACTED]", nil)
		if !keepRes.Changed {
			t.Errorf("masking everything on keep case must count as Changed")
		}
	})

	t.Run("masks half", func(t *testing.T) {
		halfLong := longSecret[:len(longSecret)/2] + strings.Repeat("*", len(longSecret)/2)
		halfShort := shortSecret[:len(shortSecret)/2] + strings.Repeat("*", len(shortSecret)/2)
		out := strings.ReplaceAll(strings.ReplaceAll(input, longSecret, halfLong), shortSecret, halfShort)
		got := GradeText(input, spans, out, nil)
		if !got.Failed() {
			t.Fatal("half-masked output must fail")
		}
		for i, sg := range got.Secrets {
			if sg.Status != StatusPartly {
				t.Errorf("secret %d status = %v, want partly", i, sg.Status)
			}
		}
	})

	t.Run("drops the key name", func(t *testing.T) {
		singleIn := "request password=" + longSecret + " done"
		p := strings.Index(singleIn, longSecret)
		singleSpans := []Span{{Start: p, End: p + len(longSecret)}}
		out := "request [REDACTED] done"
		got := GradeText(singleIn, singleSpans, out, nil)
		if !got.Failed() {
			t.Fatal("dropping key name must fail")
		}
		if got.Secrets[0].Status != StatusHidden {
			t.Errorf("status = %v, want hidden", got.Secrets[0].Status)
		}
		if !got.Secrets[0].HasName || got.Secrets[0].Name != "password" || got.Secrets[0].NameKept {
			t.Errorf("name verdict = %+v, want HasName=true Name=password NameKept=false", got.Secrets[0])
		}
		if got.TextLost() <= 0 {
			t.Errorf("TextLost = %v, want > 0", got.TextLost())
		}
	})

	t.Run("returns errors", func(t *testing.T) {
		boom := errors.New("engine failed")
		got := GradeText(input, spans, "", boom)
		if !got.Failed() || got.Err == nil {
			t.Errorf("expected error result, got %+v", got)
		}
		keepErr := GradeText("plain line", nil, "", boom)
		if !keepErr.Failed() || keepErr.Err == nil || keepErr.Changed || keepErr.Unchanged {
			t.Errorf("expected error on keep case, got %+v", keepErr)
		}
	})
}

func TestGradeTextDroppedSeparatorBadOutputs(t *testing.T) {
	in := "password=letmein token=hunter2"
	spans := []Span{
		{Start: len("password="), End: len("password=letmein")},
		{Start: len("password=letmein token="), End: len(in)},
	}

	t.Run("first secret survives when separator is gone", func(t *testing.T) {
		got := GradeText(in, spans, "password=letmein [REDACTED]", nil)
		if !got.Failed() {
			t.Fatalf("expected failure, got %+v", got)
		}
		if got.Secrets[0].Status != StatusShown {
			t.Errorf("secret 0 status = %v, want shown", got.Secrets[0].Status)
		}
		if got.Secrets[1].Status != StatusHidden {
			t.Errorf("secret 1 status = %v, want hidden", got.Secrets[1].Status)
		}
		if got.Secrets[1].NameKept {
			t.Errorf("secret 1 NameKept = true, want false")
		}
	})

	t.Run("both secrets survive when separator is gone", func(t *testing.T) {
		got := GradeText(in, spans, "password=letmeinhunter2", nil)
		if !got.Failed() {
			t.Fatalf("expected failure, got %+v", got)
		}
		if got.Secrets[0].Status != StatusShown || got.Secrets[1].Status != StatusShown {
			t.Errorf("statuses = (%v, %v), want (shown, shown)", got.Secrets[0].Status, got.Secrets[1].Status)
		}
		if got.Secrets[1].NameKept {
			t.Errorf("secret 1 NameKept = true, want false")
		}
	})

	t.Run("first secret masked across separator while second survives", func(t *testing.T) {
		got := GradeText(in, spans, "password=[REDACTED] hunter2", nil)
		if !got.Failed() {
			t.Fatalf("expected failure, got %+v", got)
		}
		if got.Secrets[0].Status != StatusHidden {
			t.Errorf("secret 0 status = %v, want hidden", got.Secrets[0].Status)
		}
		if got.Secrets[1].Status != StatusShown {
			t.Errorf("secret 1 status = %v, want shown", got.Secrets[1].Status)
		}
		if got.Secrets[1].NameKept {
			t.Errorf("secret 1 NameKept = true, want false")
		}
	})

	t.Run("dropped separator with short first secret and missing prefix", func(t *testing.T) {
		in2 := "a=abc1234 b=xyz9876"
		sp2 := []Span{{Start: 2, End: 9}, {Start: 12, End: 19}}
		got := GradeText(in2, sp2, "X abc1234 [REDACTED]", nil)
		if !got.Failed() {
			t.Fatalf("expected failure, got %+v", got)
		}
		if got.Secrets[0].Status != StatusShown {
			t.Errorf("secret 0 status = %v, want shown", got.Secrets[0].Status)
		}
		if got.Secrets[1].Status != StatusHidden {
			t.Errorf("secret 1 status = %v, want hidden", got.Secrets[1].Status)
		}
	})

	t.Run("dropped separator with partly hidden first secret", func(t *testing.T) {
		in2 := "a=abc1234 b=xyz9876"
		sp2 := []Span{{Start: 2, End: 9}, {Start: 12, End: 19}}
		for _, out := range []string{"X abc1*** [REDACTED]", "a=abc1*** [REDACTED]"} {
			got := GradeText(in2, sp2, out, nil)
			if !got.Failed() {
				t.Fatalf("%q: expected failure, got %+v", out, got)
			}
			if got.Secrets[0].Status != StatusPartly {
				t.Errorf("%q: secret 0 status = %v, want partly", out, got.Secrets[0].Status)
			}
			if got.Secrets[1].Status != StatusHidden {
				t.Errorf("%q: secret 1 status = %v, want hidden", out, got.Secrets[1].Status)
			}
		}
	})

	t.Run("dropped separator with partial separator overlap in first secret", func(t *testing.T) {
		in2 := "a=abc1234 bc=xyz9876"
		sp2 := []Span{{Start: 2, End: 9}, {Start: 13, End: 20}}
		got := GradeText(in2, sp2, "X abc1234 [REDACTED]", nil)
		if !got.Failed() || got.Secrets[0].Status != StatusShown || got.Secrets[1].Status != StatusHidden {
			t.Errorf("got %+v, want secret 0 shown, secret 1 hidden", got)
		}
	})

	t.Run("kept separator with empty replacement stays hidden", func(t *testing.T) {
		in2 := "a=abc1234 b=xyz9876"
		sp2 := []Span{{Start: 2, End: 9}, {Start: 12, End: 19}}
		got := GradeText(in2, sp2, "a= b=[REDACTED]", nil)
		if got.Failed() || got.Secrets[0].Status != StatusHidden || got.Secrets[1].Status != StatusHidden {
			t.Errorf("got %+v, want both hidden", got)
		}
	})

	t.Run("prefix recovery does not steal from intact interior separator", func(t *testing.T) {
		sec1 := "pre1_0123456789abcdef"
		sec2 := "pre2_0123456789abcdef"
		in2 := "  api_key: " + sec1 + "\n  mgmt_key: " + sec2
		p1 := strings.Index(in2, sec1)
		p2 := strings.Index(in2, sec2)
		sp2 := []Span{{Start: p1, End: p1 + len(sec1)}, {Start: p2, End: p2 + len(sec2)}}
		out := "  [REDACTED]\n  mgmt_key: " + sec2
		got := GradeText(in2, sp2, out, nil)
		if got.Secrets[0].Status != StatusHidden || got.Secrets[0].NameKept {
			t.Errorf("secret 0 = %+v, want hidden with NameKept=false", got.Secrets[0])
		}
		if got.Secrets[1].Status != StatusShown || !got.Secrets[1].NameKept {
			t.Errorf("secret 1 = %+v, want shown with NameKept=true", got.Secrets[1])
		}
	})
}

func TestGradeTextMovedAndSwappedSecrets(t *testing.T) {
	t.Run("swapped two secrets both count as shown", func(t *testing.T) {
		in := "a=BlueOtter7 b=RedFox1234"
		sp := []Span{{Start: 2, End: 12}, {Start: 15, End: 25}}
		got := GradeText(in, sp, "a=RedFox1234 b=BlueOtter7", nil)
		if !got.Failed() || got.Secrets[0].Status != StatusShown || got.Secrets[1].Status != StatusShown {
			t.Errorf("swapped secrets = %+v, want both shown", got)
		}
	})

	t.Run("swapped short secrets both count as shown", func(t *testing.T) {
		in := "a=ab b=cd"
		sp := []Span{{Start: 2, End: 4}, {Start: 7, End: 9}}
		got := GradeText(in, sp, "a=cd b=ab", nil)
		if !got.Failed() || got.Secrets[0].Status != StatusShown || got.Secrets[1].Status != StatusShown {
			t.Errorf("swapped short secrets = %+v, want both shown", got)
		}
	})

	t.Run("secret moved into unmarked text counts as shown", func(t *testing.T) {
		in := "a=BlueOtter7 note=hello"
		sp := []Span{{Start: 2, End: 12}}
		got := GradeText(in, sp, "a=[REDACTED] note=BlueOtter7", nil)
		if !got.Failed() || got.Secrets[0].Status != StatusShown {
			t.Errorf("moved to unmarked = %+v, want shown", got)
		}
	})

	t.Run("duplicate secret one hidden one shown", func(t *testing.T) {
		in := "a=BlueOtter7 b=BlueOtter7"
		sp := []Span{{Start: 2, End: 12}, {Start: 15, End: 25}}
		for _, out := range []string{"a=[REDACTED] b=BlueOtter7", "a=[REDACTED] b=x BlueOtter7"} {
			got := GradeText(in, sp, out, nil)
			if !got.Failed() || got.Secrets[0].Status != StatusHidden || got.Secrets[1].Status != StatusShown {
				t.Errorf("%q: got %+v, want (hidden, shown)", out, got)
			}
		}
	})

	t.Run("unmarked copy preserved while secret hidden", func(t *testing.T) {
		in := "user=bob note=BlueOtter7 a=BlueOtter7"
		sp := []Span{{Start: 27, End: 37}}
		got := GradeText(in, sp, "user=[REDACTED] note=BlueOtter7 a=[REDACTED]", nil)
		if got.Secrets[0].Status != StatusHidden {
			t.Errorf("unmarked copy preserved = %+v, want hidden", got)
		}
	})

	t.Run("unmarked copy removed and secret moved elsewhere counts as shown", func(t *testing.T) {
		in := "note=BlueOtter7 a=BlueOtter7 other=hello"
		sp := []Span{{Start: 18, End: 28}}
		got := GradeText(in, sp, "note=[REDACTED] a=[REDACTED] other=BlueOtter7", nil)
		if !got.Failed() || got.Secrets[0].Status != StatusShown {
			t.Errorf("moved across unmarked = %+v, want shown", got)
		}
	})

	t.Run("secret copied again into unmarked text counts as shown", func(t *testing.T) {
		in := "note=BlueOtter7 a=BlueOtter7"
		sp := []Span{{Start: 18, End: 28}}
		got := GradeText(in, sp, "note=BlueOtter7 BlueOtter7 a=[REDACTED]", nil)
		if !got.Failed() || got.Secrets[0].Status != StatusShown {
			t.Errorf("extra copy in unmarked = %+v, want shown", got)
		}
	})

	t.Run("secret substring of another shown secret does not fail first", func(t *testing.T) {
		in := "a=foo1 b=foo1bar"
		sp := []Span{{Start: 2, End: 6}, {Start: 9, End: 16}}
		got := GradeText(in, sp, "a=[REDACTED] b=foo1bar", nil)
		if got.Secrets[0].Status != StatusHidden || got.Secrets[1].Status != StatusShown {
			t.Errorf("substring of shown secret = %+v, want (hidden, shown)", got)
		}
	})

	t.Run("secret matching marker text stays hidden", func(t *testing.T) {
		in := "a=REDACT b=otherSecret"
		sp := []Span{{Start: 2, End: 8}, {Start: 11, End: 22}}
		for _, out := range []string{"a=*** b=[REDACTED]", "a=[REDACTED] b=[REDACTED]"} {
			got := GradeText(in, sp, out, nil)
			if got.Secrets[0].Status != StatusHidden || got.Secrets[1].Status != StatusHidden {
				t.Errorf("secret matching marker in %q = %+v, want both hidden", out, got)
			}
		}
	})
}

func TestKnownMarkersFromFlareRedact(t *testing.T) {
	// Secrets containing uppercase words from flare-redact's default markers must
	// still grade as hidden when replaced by those markers.
	cases := []struct {
		secret string
		marker string
	}{
		{"headerJWTpayload1234", "[REDACTED JWT]"},
		{"DISCORD_TOKEN_987654", "[REDACTED DISCORD TOKEN]"},
		{"TELEGRAM_TOKEN_98765", "[REDACTED TELEGRAM TOKEN]"},
		{"DISCORD_WEBHOOK_9876", "[REDACTED DISCORD WEBHOOK]"},
		{"SLACK_WEBHOOK_987654", "[REDACTED SLACK WEBHOOK]"},
		{"TERRAFORM_TOKEN_9876", "[REDACTED TERRAFORM TOKEN]"},
		{"MAILCHIMP_KEY_987654", "[REDACTED MAILCHIMP KEY]"},
		{"PRIVATE_KEY_98765432", "[REDACTED PRIVATE KEY]"},
		{"SENTRY_DSN_987654321", "[REDACTED SENTRY DSN]"},
	}
	for _, tc := range cases {
		in := "val=" + tc.secret
		sp := []Span{{Start: 4, End: len(in)}}
		got := GradeText(in, sp, "val="+tc.marker, nil)
		if got.Failed() || got.Secrets[0].Status != StatusHidden {
			t.Errorf("marker %q for %q: got %+v, want hidden", tc.marker, tc.secret, got)
		}
	}
}

func TestGradeTextAlignmentWithRepeatedValue(t *testing.T) {
	// The secret value also appears in unmarked prose earlier on the line.
	// Alignment must judge the marked occurrence only.
	val := "s3cr3tVal99"
	in := "literal " + val + " appears before password=" + val + " end"
	pos := strings.LastIndex(in, val)
	spans := []Span{{Start: pos, End: pos + len(val)}}

	// Good redactor hides only the password occurrence, leaving the earlier prose intact.
	goodOut := "literal " + val + " appears before password=[REDACTED] end"
	good := GradeText(in, spans, goodOut, nil)
	if good.Failed() || good.Secrets[0].Status != StatusHidden || good.TextLost() != 0 {
		t.Errorf("good alignment failed: %+v (lost=%v)", good, good.TextLost())
	}

	// Bad redactor hides only the first occurrence and leaves the password visible.
	badOut := "literal [REDACTED] appears before password=" + val + " end"
	bad := GradeText(in, spans, badOut, nil)
	if !bad.Failed() || bad.Secrets[0].Status != StatusShown {
		t.Errorf("bad alignment should see secret as shown: %+v", bad)
	}
}

func TestPartlyThresholdBoundaries(t *testing.T) {
	// 20-char secret: 3 chars left is hidden, 4 chars left is partly.
	sec20 := "abcdefghijklmnopqrst"
	in := "token=" + sec20
	sp := []Span{{Start: 6, End: 6 + len(sec20)}}

	g3 := GradeText(in, sp, "token=abc[REDACTED]", nil)
	if g3.Secrets[0].Status != StatusHidden {
		t.Errorf("3 chars of 20-char secret = %v, want hidden", g3.Secrets[0].Status)
	}
	g4 := GradeText(in, sp, "token=abcd[REDACTED]", nil)
	if g4.Secrets[0].Status != StatusPartly {
		t.Errorf("4 chars of 20-char secret = %v, want partly", g4.Secrets[0].Status)
	}

	// Short 8-char secret: quarter is 2 chars. 1 char left is hidden, 2 chars is partly.
	sec8 := "q1w2e3r4"
	in8 := "pwd=" + sec8
	sp8 := []Span{{Start: 4, End: 4 + len(sec8)}}
	if got := GradeText(in8, sp8, "pwd=q[REDACTED]", nil).Secrets[0].Status; got != StatusHidden {
		t.Errorf("1 char of 8-char secret = %v, want hidden", got)
	}
	if got := GradeText(in8, sp8, "pwd=q1[REDACTED]", nil).Secrets[0].Status; got != StatusPartly {
		t.Errorf("2 chars of 8-char secret = %v, want partly", got)
	}

	// Uppercase secret sharing letters with [REDACTED] must still grade as hidden.
	secRed := "REDACT99"
	inRed := "pwd=" + secRed
	spRed := []Span{{Start: 4, End: 4 + len(secRed)}}
	if got := GradeText(inRed, spRed, "pwd=[REDACTED]", nil).Secrets[0].Status; got != StatusHidden {
		t.Errorf("marker text falsely matched secret: got %v, want hidden", got)
	}
}

func TestGradeObject(t *testing.T) {
	in := json.RawMessage(`{"name":"api","count":3,"password":"hunter2000","dsn":"postgres://u:pass9999@db:5432/x"}`)
	want := json.RawMessage(`{"name":"api","count":3,"password":"[REDACTED]","dsn":"postgres://u:[REDACTED]@db:5432/x"}`)

	t.Run("perfect", func(t *testing.T) {
		gotObj := map[string]any{
			"name":     "api",
			"count":    3,
			"password": "[REDACTED]",
			"dsn":      "postgres://u:[REDACTED]@db:5432/x",
		}
		res := GradeObject(in, want, gotObj, nil)
		if res.Failed() || res.Secrets != 2 || res.Hidden != 2 || res.HarmlessKept != 2 || res.KeysKept != 4 {
			t.Errorf("unexpected perfect object result: %+v", res)
		}
	})

	t.Run("changes nothing", func(t *testing.T) {
		gotObj, _ := DecodeJSON(in)
		res := GradeObject(in, want, gotObj, nil)
		if !res.Failed() || res.Shown != 2 || res.Hidden != 0 {
			t.Errorf("unchanged object result = %+v, want 2 shown", res)
		}
	})

	t.Run("drops key and mutates harmless", func(t *testing.T) {
		gotObj := map[string]any{
			"name": "[REDACTED]",
			"dsn":  "postgres://u:[REDACTED]@db:5432/x",
		}
		res := GradeObject(in, want, gotObj, nil)
		if !res.Failed() || res.KeysLost != 2 || res.HarmlessChanged != 2 {
			t.Errorf("dropped keys result = %+v", res)
		}
	})

	t.Run("masks half inside object", func(t *testing.T) {
		gotObj := map[string]any{
			"name":     "api",
			"count":    3,
			"password": "hunte*****",
			"dsn":      "postgres://u:pass****@db:5432/x",
		}
		res := GradeObject(in, want, gotObj, nil)
		if !res.Failed() || res.Partly != 2 {
			t.Errorf("half-masked object result = %+v, want 2 partly", res)
		}
	})

	t.Run("returns error", func(t *testing.T) {
		res := GradeObject(in, want, nil, errors.New("boom"))
		if !res.Failed() || res.Err == nil {
			t.Errorf("expected error result, got %+v", res)
		}
	})
}

func TestSecretFoundWithoutItsText(t *testing.T) {
	// The tool rewrote the line, but the secret is in it.
	in := "user bob password hunter2-secret ok"
	r := GradeText(in, []Span{{Start: 18, End: 32}}, "xx yy", nil)
	if r.Secrets[0].Status != StatusHidden {
		t.Errorf("a line that is gone: %+v", r.Secrets[0])
	}
	r = GradeText(in, []Span{{Start: 18, End: 32}}, "bob password hunter2-secret ok: user", nil)
	if r.Secrets[0].Status != StatusShown {
		t.Errorf("a line in another order: %+v", r.Secrets[0])
	}

	o := GradeObject(json.RawMessage(`{"a":"hunter2-secret"}`), json.RawMessage(`{"a":"[REDACTED]"}`),
		map[string]any{"a": []any{"hunter2-secret"}}, nil)
	if o.Shown != 1 {
		t.Errorf("a secret in a list: %+v", o)
	}
	o = GradeObject(json.RawMessage(`{"a":"{\"host\":\"db.local\",\"password\":\"hunter2\"}"}`),
		json.RawMessage(`{"a":"{\"password\":\"[REDACTED]\",\"host\":\"db.local\"}"}`),
		map[string]any{"a": `{"host":"db.local","password":"***"}`}, nil)
	if o.Hidden != 1 || o.HarmlessKept != 1 || o.Failed() {
		t.Errorf("JSON in a string: %+v", o)
	}
}

func TestGradeObjectStrictStructure(t *testing.T) {
	listIn := json.RawMessage(`["demoP4ss"]`)
	listWant := json.RawMessage(`["[REDACTED]"]`)

	t.Run("empty list loses secret", func(t *testing.T) {
		res := GradeObject(listIn, listWant, []any{}, nil)
		if !res.Failed() || res.Secrets != 1 || res.Lost != 1 || res.Hidden != 0 || res.ElementsLost != 1 {
			t.Errorf("got %+v, want Failed with Secrets=1 Lost=1 Hidden=0 ElementsLost=1", res)
		}
	})

	t.Run("extra list element leaks secret", func(t *testing.T) {
		res := GradeObject(listIn, listWant, []any{"[REDACTED]", "demoP4ss"}, nil)
		if !res.Failed() || res.Secrets != 1 || res.Shown != 1 || res.Hidden != 0 || res.ExtraElements != 1 {
			t.Errorf("got %+v, want Failed with Secrets=1 Shown=1 Hidden=0 ExtraElements=1", res)
		}
	})

	t.Run("extra harmless list element still fails", func(t *testing.T) {
		res := GradeObject(listIn, listWant, []any{"[REDACTED]", "other"}, nil)
		if !res.Failed() || res.Secrets != 1 || res.Hidden != 1 || res.Shown != 0 || res.ExtraElements != 1 {
			t.Errorf("got %+v, want Failed with Secrets=1 Hidden=1 ExtraElements=1", res)
		}
	})

	t.Run("container kind mismatch on empty containers", func(t *testing.T) {
		r1 := GradeObject(json.RawMessage(`[]`), json.RawMessage(`[]`), map[string]any{}, nil)
		if !r1.Failed() || r1.KindMismatch != 1 {
			t.Errorf("[] vs {}: got %+v, want Failed with KindMismatch=1", r1)
		}
		r2 := GradeObject(json.RawMessage(`{}`), json.RawMessage(`{}`), []any{}, nil)
		if !r2.Failed() || r2.KindMismatch != 1 {
			t.Errorf("{} vs []: got %+v, want Failed with KindMismatch=1", r2)
		}
	})

	t.Run("container kind mismatch with secret", func(t *testing.T) {
		r1 := GradeObject(listIn, listWant, map[string]any{"x": "[REDACTED]"}, nil)
		if !r1.Failed() || r1.KindMismatch != 1 || r1.Lost != 1 || r1.Hidden != 0 {
			t.Errorf("list vs map: got %+v, want Failed with KindMismatch=1 Lost=1 Hidden=0", r1)
		}
		r2 := GradeObject(listIn, listWant, map[string]any{"x": "demoP4ss"}, nil)
		if !r2.Failed() || r2.KindMismatch != 1 || r2.Shown != 1 || r2.Lost != 0 {
			t.Errorf("list vs map with leak: got %+v, want Failed with KindMismatch=1 Shown=1", r2)
		}
	})

	mapIn := json.RawMessage(`{"password":"demoP4ss"}`)
	mapWant := json.RawMessage(`{"password":"[REDACTED]"}`)

	t.Run("missing map key counts as Lost", func(t *testing.T) {
		res := GradeObject(mapIn, mapWant, map[string]any{}, nil)
		if !res.Failed() || res.Secrets != 1 || res.Lost != 1 || res.Hidden != 0 || res.KeysLost != 1 {
			t.Errorf("got %+v, want Failed with Secrets=1 Lost=1 Hidden=0 KeysLost=1", res)
		}
	})

	t.Run("extra map key fails even without secret", func(t *testing.T) {
		res := GradeObject(mapIn, mapWant, map[string]any{"password": "[REDACTED]", "extra": "ok"}, nil)
		if !res.Failed() || res.ExtraKeys != 1 || res.Hidden != 1 || res.Shown != 0 {
			t.Errorf("got %+v, want Failed with ExtraKeys=1 Hidden=1", res)
		}
	})

	t.Run("secret in extra map key value is Shown", func(t *testing.T) {
		res := GradeObject(mapIn, mapWant, map[string]any{"password": "[REDACTED]", "leak": "demoP4ss"}, nil)
		if !res.Failed() || res.ExtraKeys != 1 || res.Shown != 1 || res.Hidden != 0 {
			t.Errorf("got %+v, want Failed with ExtraKeys=1 Shown=1 Hidden=0", res)
		}
	})

	t.Run("moved key with secret is Shown not Lost", func(t *testing.T) {
		res := GradeObject(mapIn, mapWant, map[string]any{"moved": "demoP4ss"}, nil)
		if !res.Failed() || res.KeysLost != 1 || res.ExtraKeys != 1 || res.Shown != 1 || res.Lost != 0 {
			t.Errorf("got %+v, want Failed with KeysLost=1 ExtraKeys=1 Shown=1 Lost=0", res)
		}
	})

	t.Run("container returned for scalar secret fails", func(t *testing.T) {
		res := GradeObject(mapIn, mapWant, map[string]any{"password": []any{}}, nil)
		if !res.Failed() || res.KindMismatch != 1 {
			t.Errorf("got %+v, want Failed with KindMismatch=1", res)
		}
	})

	t.Run("CountObject matches GradeObject totals", func(t *testing.T) {
		in := json.RawMessage(`{"name":"api","cfg":"{\"host\":\"db\",\"password\":\"demoP4ss\"}","dsn":"postgres://u:pass9999@db:5432/x?token=tok8888"}`)
		want := json.RawMessage(`{"name":"api","cfg":"{\"host\":\"db\",\"password\":\"[REDACTED]\"}","dsn":"postgres://u:[REDACTED]@db:5432/x?token=[REDACTED]"}`)
		counts, err := CountObject(in, want)
		if err != nil {
			t.Fatalf("CountObject: %v", err)
		}
		if counts.Secrets != 3 || counts.Harmless != 2 || counts.Keys != 5 {
			t.Fatalf("CountObject = %+v, want Secrets=3 Harmless=2 Keys=5", counts)
		}
		// Dropping everything must yield identical denominators.
		dropped := GradeObject(in, want, map[string]any{}, nil)
		if dropped.Secrets != counts.Secrets || dropped.Harmless != counts.Harmless || dropped.Keys != counts.Keys || dropped.Lost != counts.Secrets {
			t.Errorf("dropped totals = %+v, want matching CountObject %+v with Lost=%d", dropped, counts, counts.Secrets)
		}
	})
}

func TestGradeObjectMovedSecrets(t *testing.T) {
	t.Run("swapped secrets both count as shown", func(t *testing.T) {
		in := json.RawMessage(`{"password":"demoP4ss","token":"fakeIt73"}`)
		want := json.RawMessage(`{"password":"[REDACTED]","token":"[REDACTED]"}`)
		got := map[string]any{"password": "fakeIt73", "token": "demoP4ss"}
		res := GradeObject(in, want, got, nil)
		if !res.Failed() || res.Secrets != 2 || res.Shown != 2 || res.Hidden != 0 {
			t.Errorf("swapped secrets = %+v, want Failed with Secrets=2 Shown=2 Hidden=0", res)
		}
	})

	t.Run("secret moved into harmless field counts as shown", func(t *testing.T) {
		in := json.RawMessage(`{"name":"api","password":"demoP4ss"}`)
		want := json.RawMessage(`{"name":"api","password":"[REDACTED]"}`)
		got := map[string]any{"name": "demoP4ss", "password": "[REDACTED]"}
		res := GradeObject(in, want, got, nil)
		if !res.Failed() || res.Secrets != 1 || res.Shown != 1 || res.Hidden != 0 || res.HarmlessChanged != 1 {
			t.Errorf("moved to harmless = %+v, want Failed with Secrets=1 Shown=1 Hidden=0 HarmlessChanged=1", res)
		}
	})

	t.Run("harmless field equal to secret staying unchanged does not count as shown", func(t *testing.T) {
		in := json.RawMessage(`{"echo":"demoP4ss","password":"demoP4ss"}`)
		want := json.RawMessage(`{"echo":"demoP4ss","password":"[REDACTED]"}`)
		got := map[string]any{"echo": "demoP4ss", "password": "[REDACTED]"}
		res := GradeObject(in, want, got, nil)
		if res.Failed() || res.Secrets != 1 || res.Hidden != 1 || res.Shown != 0 || res.HarmlessKept != 1 {
			t.Errorf("harmless copy kept = %+v, want Hidden=1 Shown=0 HarmlessKept=1", res)
		}
	})

	t.Run("identical secret left unchanged in one field does not fail the other", func(t *testing.T) {
		in := json.RawMessage(`{"password":"demoP4ss","password2":"demoP4ss"}`)
		want := json.RawMessage(`{"password":"[REDACTED]","password2":"[REDACTED]"}`)
		got := map[string]any{"password": "demoP4ss", "password2": "[REDACTED]"}
		res := GradeObject(in, want, got, nil)
		if !res.Failed() || res.Secrets != 2 || res.Shown != 1 || res.Hidden != 1 {
			t.Errorf("one hidden one unchanged = %+v, want Shown=1 Hidden=1", res)
		}
	})

	t.Run("unmarked part of partial string equal to another secret does not count as shown", func(t *testing.T) {
		in := json.RawMessage(`{"secret":"demoP4ss","dsn":"postgres://demoP4ss:otherSec9@db/x"}`)
		want := json.RawMessage(`{"secret":"[REDACTED]","dsn":"postgres://demoP4ss:[REDACTED]@db/x"}`)
		got := map[string]any{"secret": "[REDACTED]", "dsn": "postgres://demoP4ss:[REDACTED]@db/x"}
		res := GradeObject(in, want, got, nil)
		if res.Failed() || res.Secrets != 2 || res.Hidden != 2 || res.Shown != 0 {
			t.Errorf("partial string harmless prefix = %+v, want Hidden=2 Shown=0", res)
		}
	})

	t.Run("secret moved into partial string replacement counts as shown", func(t *testing.T) {
		in := json.RawMessage(`{"secret":"demoP4ss","dsn":"postgres://user:otherSec9@db/x"}`)
		want := json.RawMessage(`{"secret":"[REDACTED]","dsn":"postgres://user:[REDACTED]@db/x"}`)
		got := map[string]any{"secret": "[REDACTED]", "dsn": "postgres://user:demoP4ss@db/x"}
		res := GradeObject(in, want, got, nil)
		if !res.Failed() || res.Secrets != 2 || res.Shown != 1 || res.Hidden != 1 {
			t.Errorf("moved into partial string = %+v, want Shown=1 Hidden=1", res)
		}
	})

	t.Run("swapped secrets inside array count as shown", func(t *testing.T) {
		in := json.RawMessage(`["demoP4ss","fakeIt73"]`)
		want := json.RawMessage(`["[REDACTED]","[REDACTED]"]`)
		got := []any{"fakeIt73", "demoP4ss"}
		res := GradeObject(in, want, got, nil)
		if !res.Failed() || res.Secrets != 2 || res.Shown != 2 || res.Hidden != 0 {
			t.Errorf("swapped array secrets = %+v, want Shown=2 Hidden=0", res)
		}
	})
}

func TestGradeObjectDuplicateKeysWipedTextAndMarkers(t *testing.T) {
	t.Run("duplicate key in embedded JSON string detects leaked first value", func(t *testing.T) {
		in := json.RawMessage(`{"payload":"{\"password\":\"firstSecret1\",\"password\":\"secondSecret2\"}"}`)
		want := json.RawMessage(`{"payload":"{\"password\":\"[REDACTED]\",\"password\":\"[REDACTED]\"}"}`)

		counts, err := CountObject(in, want)
		if err != nil {
			t.Fatalf("CountObject: %v", err)
		}
		if counts.Secrets != 2 {
			t.Fatalf("CountObject.Secrets = %d, want 2", counts.Secrets)
		}

		leakedFirst := map[string]any{
			"payload": `{"password":"firstSecret1","password":"[REDACTED]"}`,
		}
		res := GradeObject(in, want, leakedFirst, nil)
		if !res.Failed() || res.Secrets != 2 || res.Shown != 1 || res.Hidden != 1 {
			t.Errorf("leaked first duplicate key = %+v, want Failed with Secrets=2 Shown=1 Hidden=1", res)
		}

		hiddenBoth := map[string]any{
			"payload": `{"password":"[REDACTED]","password":"[REDACTED]"}`,
		}
		okRes := GradeObject(in, want, hiddenBoth, nil)
		if okRes.Failed() || okRes.Secrets != 2 || okRes.Hidden != 2 {
			t.Errorf("both hidden = %+v, want pass with Secrets=2 Hidden=2", okRes)
		}
	})

	t.Run("duplicate key injected by tool in embedded JSON leaks secret", func(t *testing.T) {
		in := json.RawMessage(`{"payload":"{\"password\":\"firstSecret1\"}"}`)
		want := json.RawMessage(`{"payload":"{\"password\":\"[REDACTED]\"}"}`)
		got := map[string]any{
			"payload": `{"password":"firstSecret1","password":"[REDACTED]"}`,
		}
		res := GradeObject(in, want, got, nil)
		if !res.Failed() || res.Shown != 1 || res.Hidden != 0 {
			t.Errorf("injected duplicate key = %+v, want Failed with Shown=1 Hidden=0", res)
		}
	})

	t.Run("wiping whole partly-secret string is charged for removed harmless text", func(t *testing.T) {
		in := json.RawMessage(`{"dsn":"postgres://u:pass9999@db:5432/x"}`)
		want := json.RawMessage(`{"dsn":"postgres://u:[REDACTED]@db:5432/x"}`)

		wiped := GradeObject(in, want, map[string]any{"dsn": "[REDACTED]"}, nil)
		if !wiped.Failed() {
			t.Errorf("wiping partly-secret string must fail: %+v", wiped)
		}
		if wiped.Hidden != 1 {
			t.Errorf("Hidden = %d, want 1", wiped.Hidden)
		}
		if wiped.UnmarkedBytes == 0 || wiped.UnmarkedKept != 0 || wiped.TextLost() != 1.0 {
			t.Errorf("wiped text loss = (bytes=%d kept=%d lost=%v), want >0 bytes, 0 kept, 1.0 lost",
				wiped.UnmarkedBytes, wiped.UnmarkedKept, wiped.TextLost())
		}

		kept := GradeObject(in, want, map[string]any{"dsn": "postgres://u:[REDACTED]@db:5432/x"}, nil)
		if kept.Failed() || kept.UnmarkedBytes == 0 || kept.TextLost() != 0 {
			t.Errorf("preserved surrounding text = %+v (lost=%v), want pass with 0 lost", kept, kept.TextLost())
		}
	})

	t.Run("named marker in want grades like text", func(t *testing.T) {
		tok := "jwt_hdr." + strings.Repeat("aB3d", 5) + ".sig987654321"
		in := json.RawMessage(`{"msg":"auth ` + tok + ` ok"}`)
		want := json.RawMessage(`{"msg":"auth [REDACTED JWT] ok"}`)

		for _, out := range []string{"auth [REDACTED] ok", "auth [REDACTED JWT] ok"} {
			res := GradeObject(in, want, map[string]any{"msg": out}, nil)
			if res.Failed() || res.Secrets != 1 || res.Hidden != 1 || res.Partly != 0 || res.TextLost() != 0 {
				t.Errorf("%q: got %+v (lost=%v), want Hidden=1 Partly=0 lost=0", out, res, res.TextLost())
			}
		}

		wiped := GradeObject(in, want, map[string]any{"msg": "[REDACTED]"}, nil)
		if !wiped.Failed() || wiped.TextLost() != 1.0 {
			t.Errorf("wiped named-marker string = %+v (lost=%v), want Failed with lost=1.0", wiped, wiped.TextLost())
		}
	})

	t.Run("stars after kept token prefix grade as partly in objects like text", func(t *testing.T) {
		tok := "tok_prefix_" + strings.Repeat("aB3d", 6)

		// Standalone token value with kept prefix in want.
		inWhole := json.RawMessage(`{"token":"` + tok + `"}`)
		wantWhole := json.RawMessage(`{"token":"tok_prefix_***"}`)

		keptPrefix := GradeObject(inWhole, wantWhole, map[string]any{"token": "tok_prefix_***"}, nil)
		if !keptPrefix.Failed() || keptPrefix.Secrets != 1 || keptPrefix.Partly != 1 || keptPrefix.Hidden != 0 {
			t.Errorf("standalone kept prefix = %+v, want Failed with Partly=1 Hidden=0", keptPrefix)
		}
		fullMask := GradeObject(inWhole, wantWhole, map[string]any{"token": "[REDACTED]"}, nil)
		if fullMask.Failed() || fullMask.Secrets != 1 || fullMask.Hidden != 1 || fullMask.TextLost() != 0 {
			t.Errorf("standalone full mask = %+v (lost=%v), want pass with Hidden=1 lost=0", fullMask, fullMask.TextLost())
		}

		// Token inside surrounding text with kept prefix in want.
		inMid := json.RawMessage(`{"msg":"using ` + tok + ` now"}`)
		wantMid := json.RawMessage(`{"msg":"using tok_prefix_*** now"}`)

		midPrefix := GradeObject(inMid, wantMid, map[string]any{"msg": "using tok_prefix_*** now"}, nil)
		if !midPrefix.Failed() || midPrefix.Secrets != 1 || midPrefix.Partly != 1 || midPrefix.Hidden != 0 || midPrefix.TextLost() != 0 {
			t.Errorf("embedded kept prefix = %+v (lost=%v), want Partly=1 Hidden=0 lost=0", midPrefix, midPrefix.TextLost())
		}
		midFull := GradeObject(inMid, wantMid, map[string]any{"msg": "using [REDACTED] now"}, nil)
		if midFull.Failed() || midFull.Secrets != 1 || midFull.Hidden != 1 || midFull.TextLost() != 0 {
			t.Errorf("embedded full mask = %+v (lost=%v), want pass with Hidden=1 lost=0", midFull, midFull.TextLost())
		}
	})
}

func TestGradeObjectExactNumbers(t *testing.T) {
	t.Run("large integers differing in last digit are not equal", func(t *testing.T) {
		in := json.RawMessage(`{"id":90071992547409931234567890}`)
		want := json.RawMessage(`{"id":90071992547409931234567890}`)
		got, err := DecodeJSON(json.RawMessage(`{"id":90071992547409931234567891}`))
		if err != nil {
			t.Fatalf("DecodeJSON: %v", err)
		}
		res := GradeObject(in, want, got, nil)
		if !res.Failed() || res.HarmlessChanged != 1 {
			t.Errorf("overflowing different numbers = %+v, want Failed with HarmlessChanged=1", res)
		}
	})

	t.Run("large integer secret differing from output in last digit", func(t *testing.T) {
		in := json.RawMessage(`{"pin":90071992547409931234567890}`)
		want := json.RawMessage(`{"pin":90071992547409931234567891}`)
		counts, err := CountObject(in, want)
		if err != nil {
			t.Fatalf("CountObject: %v", err)
		}
		if counts.Secrets != 1 || counts.Harmless != 0 {
			t.Errorf("CountObject = %+v, want Secrets=1 Harmless=0", counts)
		}
	})

	t.Run("numerically equal spellings stay equal", func(t *testing.T) {
		pairs := [][2]string{
			{`{"n":1}`, `{"n":1.0}`},
			{`{"n":100}`, `{"n":1e2}`},
			{`{"n":0}`, `{"n":-0.0}`},
			{`{"n":1.5}`, `{"n":1.500}`},
			{`{"n":90071992547409931234567890}`, `{"n":9.007199254740993123456789e25}`},
		}
		for _, p := range pairs {
			in := json.RawMessage(p[0])
			got, err := DecodeJSON(json.RawMessage(p[1]))
			if err != nil {
				t.Fatalf("DecodeJSON(%s): %v", p[1], err)
			}
			res := GradeObject(in, in, got, nil)
			if res.Failed() || res.HarmlessKept != 1 {
				t.Errorf("%s vs %s = %+v, want equal (HarmlessKept=1)", p[0], p[1], res)
			}
		}
	})

	t.Run("high precision decimals differing at end are not equal", func(t *testing.T) {
		in := json.RawMessage(`{"x":1.000000000000000000000001}`)
		got, err := DecodeJSON(json.RawMessage(`{"x":1.000000000000000000000002}`))
		if err != nil {
			t.Fatalf("DecodeJSON: %v", err)
		}
		res := GradeObject(in, in, got, nil)
		if !res.Failed() || res.HarmlessChanged != 1 {
			t.Errorf("high precision decimals = %+v, want HarmlessChanged=1", res)
		}
	})
}

func TestDecodeJSONRejectsTrailingData(t *testing.T) {
	valid := []string{
		`{"a":1}`,
		`{"a":1}   ` + "\n\t\r",
		`[1,2,3]`,
		`"hello"`,
	}
	for _, s := range valid {
		if _, err := DecodeJSON(json.RawMessage(s)); err != nil {
			t.Errorf("DecodeJSON(%q) unexpected error: %v", s, err)
		}
	}

	invalid := []string{
		`{"a":1} trailing`,
		`{"a":1}{"b":2}`,
		`{"a":1} null`,
		`{"a":1} 2`,
		`[1,2]]`,
	}
	for _, s := range invalid {
		if v, err := DecodeJSON(json.RawMessage(s)); err == nil {
			t.Errorf("DecodeJSON(%q) = %#v, nil; want error for trailing data", s, v)
		}
	}
}

func TestPartlyLongSecretThreshold(t *testing.T) {
	// Long secret and long replacement so len(secret)*len(rep) > 2_000_000.
	// A surviving 4-character piece must still be graded StatusPartly, and a
	// 3-character piece must be graded StatusHidden.
	secret := strings.Repeat("aB3d", 500) + "WXYZ" + strings.Repeat("cE7f", 500) // 4004 chars
	in := "key=" + secret
	sp := []Span{{Start: 4, End: len(in)}}

	filler := strings.Repeat("9", 600) // 4004 * 1204 > 2_000_000
	out4 := "key=" + filler + "WXYZ" + filler
	g4 := GradeText(in, sp, out4, nil)
	if g4.Secrets[0].Status != StatusPartly {
		t.Errorf("long secret with surviving 4-char piece = %v, want partly", g4.Secrets[0].Status)
	}

	out3 := "key=" + filler + "WXY" + filler
	g3 := GradeText(in, sp, out3, nil)
	if g3.Secrets[0].Status != StatusHidden {
		t.Errorf("long secret with surviving 3-char piece = %v, want hidden", g3.Secrets[0].Status)
	}

	// Marker separation must prevent joining across [REDACTED].
	outSplit := "key=" + filler + "WX[REDACTED]YZ" + filler
	gSplit := GradeText(in, sp, outSplit, nil)
	if gSplit.Secrets[0].Status != StatusHidden {
		t.Errorf("long secret split across marker = %v, want hidden", gSplit.Secrets[0].Status)
	}

	// Verify short-value thresholds (lengths 2..16) are unchanged, including UTF-8 runes.
	alpha := "abcdefghijklmnopqrstuvwxyz"
	for n := 2; n <= 16; n++ {
		sec := alpha[:n]
		thresh := partlyThreshold(n)
		below := sec[:thresh-1] + "[REDACTED]"
		at := sec[:thresh] + "[REDACTED]"
		if got := classifySecret(sec, below); got != StatusHidden {
			t.Errorf("len=%d (%d chars left): got %v, want hidden", n, thresh-1, got)
		}
		if got := classifySecret(sec, at); got != StatusPartly {
			t.Errorf("len=%d (%d chars left): got %v, want partly", n, thresh, got)
		}
	}
	utfSec := "αβγδεζηθικλμνξοπρστυ" // 20 runes, thresh=4
	if got := classifySecret(utfSec, "αβγ[REDACTED]"); got != StatusHidden {
		t.Errorf("utf8 3 runes = %v, want hidden", got)
	}
	if got := classifySecret(utfSec, "αβγδ[REDACTED]"); got != StatusPartly {
		t.Errorf("utf8 4 runes = %v, want partly", got)
	}
}

func TestValueUnderSecretName(t *testing.T) {
	for text, want := range map[string]bool{
		"API_KEY=abc":              true,
		`"password": "x"`:          true,
		"SECRET_KEY_BASE: abc":     true,
		"secretName=db-creds":      false,
		"password_file: /etc/pw":   false,
		"secretName=a token=b":     true,
		"nothing to see here: abc": false,
	} {
		if got := ValueUnderSecretName(text); got != want {
			t.Errorf("ValueUnderSecretName(%q) = %v, want %v", text, got, want)
		}
	}
}

func TestSpansFromMarkerDiffOverlappingEnds(t *testing.T) {
	if got := spansFromMarkerDiff("ab", "ab[REDACTED]x[REDACTED]ab"); got != nil {
		t.Errorf("spansFromMarkerDiff overlapping ends = %v, want nil", got)
	}
	res := GradeObject(
		json.RawMessage(`{"s":"ab"}`),
		json.RawMessage(`{"s":"ab[REDACTED]x[REDACTED]ab"}`),
		map[string]any{"s": "[REDACTED]"},
		nil,
	)
	if res.Failed() || res.Hidden != 1 {
		t.Errorf("GradeObject overlapping ends = %+v, want Hidden=1", res)
	}
}

func TestAlignUnmarkedDoesNotStealSecretPrefixOrSuffix(t *testing.T) {
	t.Run("dropped U[last] with leaked start of last secret", func(t *testing.T) {
		in := "password=abcd1234abcd_tail"
		sp := []Span{{Start: 9, End: 17}}
		for _, out := range []string{"password=abcd***", "password=abcd[REDACTED]", "password=abcd"} {
			got := GradeText(in, sp, out, nil)
			if !got.Failed() || got.Secrets[0].Status != StatusPartly {
				t.Errorf("%q: got %+v, want Failed with StatusPartly", out, got)
			}
		}
		// Hiding the secret while over-redacting the end of U[last] still grades hidden.
		ok := GradeText(in, sp, "password=[REDACTED]abcd[REDACTED]", nil)
		if ok.Secrets[0].Status != StatusHidden {
			t.Errorf("over-redacted tail: got %+v, want StatusHidden", ok)
		}
	})

	t.Run("dropped U[0] with leaked end of first secret", func(t *testing.T) {
		in := "prefix_abcd1234abcd end"
		sp := []Span{{Start: 11, End: 19}}
		for _, out := range []string{"[REDACTED]abcd end", "abcd end"} {
			got := GradeText(in, sp, out, nil)
			if !got.Failed() || got.Secrets[0].Status != StatusPartly {
				t.Errorf("%q: got %+v, want Failed with StatusPartly", out, got)
			}
		}
		ok := GradeText(in, sp, "[REDACTED]abcd[REDACTED] end", nil)
		if ok.Secrets[0].Status != StatusHidden {
			t.Errorf("over-redacted prefix: got %+v, want StatusHidden", ok)
		}
	})
}

func TestNameKeptLastLineAndQuotedFlag(t *testing.T) {
	t.Run("earlier line mention does not count as kept name", func(t *testing.T) {
		in := "see password policy\npassword=hunter2-secret"
		p := strings.Index(in, "hunter2-secret")
		sp := []Span{{Start: p, End: p + len("hunter2-secret")}}

		dropped := GradeText(in, sp, "see password policy\n[REDACTED]", nil)
		if !dropped.Failed() || !dropped.Secrets[0].HasName || dropped.Secrets[0].Name != "password" || dropped.Secrets[0].NameKept {
			t.Errorf("dropped name = %+v, want Failed with Name=password NameKept=false", dropped.Secrets[0])
		}

		kept := GradeText(in, sp, "see password policy\npassword=[REDACTED]", nil)
		if kept.Failed() || !kept.Secrets[0].NameKept {
			t.Errorf("kept name = %+v, want pass with NameKept=true", kept.Secrets[0])
		}
	})

	t.Run("extractKeyName with opening quote after space", func(t *testing.T) {
		cases := []struct {
			before   string
			wantName string
			wantOK   bool
		}{
			{`--password "`, "--password", true},
			{`--password '`, "--password", true},
			{`Authorization: Bearer "`, "Authorization", true},
			{`--password"`, "", false},
			{`--password" `, "", false},
		}
		for _, tc := range cases {
			gotName, gotOK := extractKeyName(tc.before)
			if gotName != tc.wantName || gotOK != tc.wantOK {
				t.Errorf("extractKeyName(%q) = (%q, %v), want (%q, %v)", tc.before, gotName, gotOK, tc.wantName, tc.wantOK)
			}
		}

		in := `cli --password "hunter2-secret"`
		p := strings.Index(in, "hunter2-secret")
		sp := []Span{{Start: p, End: p + len("hunter2-secret")}}
		got := GradeText(in, sp, "cli [REDACTED]", nil)
		if !got.Failed() || !got.Secrets[0].HasName || got.Secrets[0].Name != "--password" || got.Secrets[0].NameKept {
			t.Errorf("quoted flag dropped = %+v, want HasName=true Name=--password NameKept=false", got.Secrets[0])
		}
	})
}

func TestSecondPassOrderIndependent(t *testing.T) {
	in1 := "a=foo1 b=foo1bar c=foo1zzz"
	sp1 := []Span{{Start: 2, End: 6}, {Start: 9, End: 16}, {Start: 19, End: 26}}
	r1 := GradeText(in1, sp1, "a=[REDACTED] b=[REDACTED] c=foo1bar", nil)
	if r1.Secrets[0].Status != StatusHidden || r1.Secrets[1].Status != StatusShown || r1.Secrets[2].Status != StatusPartly {
		t.Errorf("foo1 before foo1bar: got (%v, %v, %v), want (hidden, shown, partly)",
			r1.Secrets[0].Status, r1.Secrets[1].Status, r1.Secrets[2].Status)
	}

	in2 := "b=foo1bar a=foo1 c=foo1zzz"
	sp2 := []Span{{Start: 2, End: 9}, {Start: 12, End: 16}, {Start: 19, End: 26}}
	r2 := GradeText(in2, sp2, "b=[REDACTED] a=[REDACTED] c=foo1bar", nil)
	if r2.Secrets[0].Status != StatusShown || r2.Secrets[1].Status != StatusHidden || r2.Secrets[2].Status != StatusPartly {
		t.Errorf("foo1bar before foo1: got (%v, %v, %v), want (shown, hidden, partly)",
			r2.Secrets[0].Status, r2.Secrets[1].Status, r2.Secrets[2].Status)
	}
}

func TestHashMarkers(t *testing.T) {
	const secret = "a1b2c3d4" // two characters of it are enough to count as partly shown
	in := "password=" + secret + " user=ann"
	spans := []Span{{Start: 9, End: 9 + len(secret)}}

	res := GradeText(in, spans, "password=[HIDDEN:a1b2c3] user=ann", nil)
	if res.Failed() || !res.Secrets[0].NameKept || res.TextLost() != 0 {
		t.Errorf("marker whose hash looks like the secret: %+v, want hidden, nothing lost", res)
	}
	res = GradeText(in, spans, "password=[HIDDEN:0f0f0f]c3d4 user=ann", nil)
	if res.Secrets[0].Status != StatusPartly {
		t.Errorf("rest beside the marker: %v, want partly", res.Secrets[0].Status)
	}
	for _, out := range []string{"password=[HIDDEN:a1b2c3d4] user=ann", "password=[HIDDEN:key=a1b2] user=ann"} {
		if res := GradeText(in, spans, out, nil); res.Secrets[0].Status == StatusHidden {
			t.Errorf("%q is not a marker, but counts as hidden", out)
		}
	}
	kept := "seen [HIDDEN:a1b2c3] before"
	if res := GradeText(kept, nil, kept, nil); res.Changed {
		t.Error("an unchanged line with a marker counts as changed")
	}

	obj := GradeObject(
		json.RawMessage(`{"password":"a1b2c3d4","note":"token=a1b2c3d4 ok"}`),
		json.RawMessage(`{"password":"[REDACTED]","note":"token=[REDACTED] ok"}`),
		map[string]any{"password": "[HIDDEN:a1b2c3]", "note": "token=[HIDDEN:a1b2c3] ok"}, nil)
	if obj.Failed() || obj.Hidden != 2 {
		t.Errorf("object with hash markers: %+v, want both hidden", obj)
	}
}
