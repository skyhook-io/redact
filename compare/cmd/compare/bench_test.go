package main

import (
	"slices"
	"testing"
)

func TestGenerateLogSampleDeterministic(t *testing.T) {
	a := generateLogSample()
	b := generateLogSample()
	if len(a) != benchLineCount {
		t.Fatalf("len = %d, want %d", len(a), benchLineCount)
	}
	if !slices.Equal(a, b) {
		t.Fatal("generateLogSample is not deterministic")
	}
	chunk := make64KBChunk(a)
	if len(chunk) < benchChunkTarget {
		t.Fatalf("chunk len = %d, want >= %d", len(chunk), benchChunkTarget)
	}
	for _, w := range makeWorstCases() {
		if n := len(w.Text); n < 60*1024 || n > 1100*1024 {
			t.Errorf("%s has %d bytes", w.Name, n)
		}
	}

}
