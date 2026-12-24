package engine

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// slowScan is index.scan written in the simplest way: every anchor of every
// detector is tried at every position.
func slowScan(ds []detector, text string, start, limit int, b *block, out []Finding) (int, []Finding) {
	resume := make([]int, len(ds))
	opened := false
	for at := start; at < limit; at++ {
		for i, d := range ds {
			if at < resume[i] || !slices.ContainsFunc(d.anchors, func(a string) bool {
				return limit-at >= len(a) && (text[at:at+len(a)] == a || d.fold && eqFold(text[at:at+len(a)], a))
			}) {
				continue
			}
			bol := start + strings.LastIndexByte(text[start:at], '\n') + 1
			eol := strings.TrimSuffix(strings.TrimSuffix(text[:min(lineEnd(text, at), limit)], "\n"), "\r")
			var fs []Finding
			var r int
			if d.match == nil {
				fs, r = matchField(eol[bol:], at-bol, len(d.anchors[0]), nil, &quoteCursor{})
			} else {
				fs, r = d.match(eol[bol:], max(resume[i]-bol, 0), at-bol, nil)
			}
			resume[i] = bol + r
			for _, f := range fs {
				f.Rule, f.Start, f.End = d.id, f.Start+bol, f.End+bol
				if f.Start < f.End {
					out = append(out, f)
				}
			}
			if len(fs) == 0 || fs[len(fs)-1].opens == opensNothing {
				continue
			}
			f := fs[len(fs)-1]
			if b.kind == opensManifest && !b.manifest.endsAt(f.opens, f.Start) || opened && b.kind != opensPair && b.kind != opensManifest {
				continue
			}
			opened = true
			b.start(eol[bol:], f.opens, f.Start)
			limit = lineEnd(text, at)
			if f.opens == opensManifest {
				out = b.manifest.above(text, bol, &b.budget, out)
			}
		}
	}
	return limit, out
}

func checkScan(t *testing.T, x *index, text string) {
	t.Helper()
	b, slow := block{budget: 8*len(text) + 1<<20}, block{budget: 8*len(text) + 1<<20}
	got, want := []Finding(nil), []Finding(nil)
	for i, j := 0, 0; i < len(text); {
		i, got = x.scan(text, i, len(text), &b, got)
		j, want = slowScan(x.detectors, text, j, len(text), &slow, want)
		sortFindings(got)
		sortFindings(want)
		if i != j || !slices.Equal(got, want) {
			t.Fatalf("in    %q\n  got  %d %+v\n  want %d %+v", text, i, got, j, want)
		}
	}
}

// TestScan checks that looking anchors up by three bytes finds every one.
func TestScan(t *testing.T) {
	x := std()
	var pieces []string
	for _, c := range loadCases(t) {
		checkScan(t, x, c.Input)
		pieces = append(pieces, c.Input, c.Input[:len(c.Input)/2], c.Input[len(c.Input)/2:])
	}
	for _, d := range x.detectors {
		for _, a := range d.anchors {
			pieces = append(pieces, a, a[1:], a[:len(a)-1])
			if d.fold {
				pieces = append(pieces, strings.ToUpper(a))
			}
		}
	}
	seps := []string{"", "", " ", "=", ": ", "\n", "\r\n", `"`, `\n`, "/"}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 1000 {
		var b strings.Builder
		for range 1 + rng.IntN(12) {
			b.WriteString(pieces[rng.IntN(len(pieces))])
			b.WriteString(seps[rng.IntN(len(seps))])
		}
		checkScan(t, x, b.String())
	}
}
