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
