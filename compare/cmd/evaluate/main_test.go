package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestCoverage(t *testing.T) {
	s := scores{}
	// Adjacent findings cover the core, but a single-character gap is a miss.
	e := example{Text: "🔑abcdefgh", Spans: []span{
		{Start: 0, End: 6, Core: []int{1, 5}},
		{Start: 1, End: 7},
		{Start: 1, End: 5, Neutral: true},
	}, Negatives: []span{{Start: 0, End: 1}, {Start: 4, End: 6}, {Start: 5, End: 6}}}
	if err := s.score("x", e, []span{{Start: 3, End: 5}, {Start: 1, End: 3}, {Start: 6, End: 8}}); err != nil {
		t.Fatal(err)
	}
	want := scores{"x · secrets fully covered": {true, false}, "x · lookalikes touched": {false, true, false}}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("got %v, want %v", s, want)
	}
}

func TestUnicodeOffsets(t *testing.T) {
	text := "🔑 password=example-12345"
	got := findings(text)
	if len(got) != 1 || got[0].Start != 11 || got[0].End != len([]rune(text)) {
		t.Fatalf("wrong offsets: %+v", got)
	}
}

func TestInvalidSpans(t *testing.T) {
	for _, bad := range []span{{Start: -1, End: 1}, {Start: 0, End: 2}, {Start: 0, End: 1, Core: []int{0, 2}}} {
		if err := (scores{}).score("x", example{Text: "a", Spans: []span{bad}}, nil); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestJSONFragment(t *testing.T) {
	const fragment = "a&b\n\"<data>"
	b, err := json.Marshal(map[string]any{"key": fragment, "other": 12345})
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{fragment, "12345"} {
		if !strings.Contains(string(b), jsonFragment(part)) {
			t.Fatal("lost fragment during JSON encoding")
		}
	}
}

func TestCredDetXExport(t *testing.T) {
	const input = `{"id":"one","text":"🔑 password=example-12345"}
{"id":"two","text":"ok"}`
	var out strings.Builder
	if err := exportCredDetX(strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	const want = `{"id":"one","spans":[{"end":24,"start":11}]}
{"id":"two","spans":[]}
`
	if out.String() != want {
		t.Fatalf("unexpected export: %s", out.String())
	}
	if err := exportCredDetX(strings.NewReader(`{"text":"ok"}`), &out); err == nil {
		t.Fatal("accepted a missing ID")
	}
}
