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
