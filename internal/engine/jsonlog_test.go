package engine

import (
	"strings"
	"testing"
)

func TestJSONLogOffsets(t *testing.T) {
	for _, tc := range []struct{ line, secret string }{
		{`[INFO] {"args":["mysql","\u002dpabc\u003ddef"]}`, `abc\u003ddef`},
		{`INFO payload={"command":["redis-cli","-a","demo\"a\/b"]}`, `demo\"a\/b`},
		{`{"args":["curl","-u","na\ud83d\ude80me:demo\u0040pw"]}`, `demo\u0040pw`},
		{`{"value":"${DB:-demo\u003dpw}","extra":[{}],"name":"DB_PASSWORD"}`, `demo\u003dpw`},
		{`{"Value":"demo\u0040pw","Key":"DB_PASSWORD"}`, `demo\u0040pw`},
		{`[{"args":["redis-cli","-a","demoPass42"]}]`, "demoPass42"},
	} {
		raw := "ok\n\x1b[32m" + tc.line + "\x1b[0m\r\nok"
		fs := Find(raw)
		if len(fs) != 1 || fs[0].Rule != "json-log" || raw[fs[0].Start:fs[0].End] != tc.secret {
			t.Errorf("Find(%q): %+v", raw, fs)
		}
		r := Rules{IDs: NewIDKey()}
		want := strings.Replace(raw, tc.secret, r.IDs.marker(tc.secret), 1)
		if got := r.Text(raw); got != want || r.Text(got) != got {
			t.Errorf("%q: got %q, want %q", raw, got, want)
		}
	}
}

func TestJSONLogBoundaries(t *testing.T) {
	const cmd = `{"args":["redis-cli","-a","demoPass42"]}`
	const ordinary = `,"password":"demoRaw99"`
	for _, raw := range []string{
		`{"nested":` + cmd + ordinary + `,"nested":false}`,
		`{"nested":` + cmd + ordinary + `,"\u006eested":true}`,
		`{"nested":` + cmd + ordinary + `,}`,
		`{"nested":` + cmd + ordinary + `,"deep":` + strings.Repeat("[", maxDepth) + strings.Repeat("]", maxDepth) + `}`,
	} {
		if got := Text(raw); got != strings.Replace(raw, "demoRaw99", Marker, 1) {
			t.Errorf("unexpected fallback: %.160q", got)
		}
	}
	for _, raw := range []string{
		`{"command":["redis-cli"],"other":{"args":["-a","demoPass42"]}}`,
		`{"value":"info","other":{"name":"DB_PASSWORD"}}`,
		`{"value":"$DB_PASSWORD","name":"DB_PASSWORD"}`,
		`{"args":["redis-cli","-a",null,"PING"]}`,
		`{"args":["echo","--password",""]}`,
		`{"value":"on","name":"LOG_LEVEL"}`,
		`{"args":["redis-cli","-a","[REDACTED]"]}`,
	} {
		if got := Text(raw); got != raw || len(Find(raw)) != 0 {
			t.Errorf("unexpected change %q -> %q, %+v", raw, got, Find(raw))
		}
	}
}

func TestJSONLogRules(t *testing.T) {
	r, err := Compile(Config{Fields: []string{"internal_ref"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	r, err = r.WithSecrets("demoExact")
	if err != nil {
		t.Fatal(err)
	}
	const raw = `{"value":"abc","name":"INTERNAL_REF","note":"demoExact"}`
	const want = `{"value":"[REDACTED]","name":"INTERNAL_REF","note":"[REDACTED]"}`
	if got := r.Text(raw); got != want || Text(raw) != raw {
		t.Fatal(got)
	}
}

func BenchmarkJSONLog(b *testing.B) {
	for name, line := range map[string]string{
		"flat":     `{"level":"info","msg":"started","name":"checkout","value":"ready"}`,
		"args":     `INFO payload={"command":["redis-cli"],"args":["-a","demoPass42","PING"]}`,
		"pair":     `{"value":"demoPass42","name":"DB_PASSWORD"}`,
		"repeated": `[` + strings.Repeat(`{"args":["echo","hello"]},`, 1000) + `{}]`,
		"braces":   strings.Repeat("{ ", 50000) + `{"args":[]}`,
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(line)))
			for b.Loop() {
				Text(line)
			}
		})
	}
}
