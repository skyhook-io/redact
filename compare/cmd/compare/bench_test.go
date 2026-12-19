package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/skyhook-io/redact/compare"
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

	chunks := make64KBChunks(a)
	if len(chunks) < 2 {
		t.Fatalf("got %d chunks, want multiple ~64 KB pieces covering the whole sample", len(chunks))
	}
	if got, want := strings.Join(chunks, "\n"), strings.Join(a, "\n"); got != want {
		t.Fatalf("joined chunks differ from full sample (got %d bytes, want %d)", len(got), len(want))
	}
	for i, c := range chunks {
		if len(c) == 0 || len(c) > benchChunkTarget {
			t.Errorf("chunk %d has %d bytes, want in (0, %d]", i, len(c), benchChunkTarget)
		}
		if i < len(chunks)-1 && len(c) < benchChunkTarget-1024 {
			t.Errorf("non-final chunk %d has %d bytes, want close to %d", i, len(c), benchChunkTarget)
		}
	}
	// Verify all 10 secret lines appear across the chunks and are not all in chunk 0.
	foundSecrets := 0
	inFirstChunk := 0
	for i := benchSecretEvery / 2; i < len(a); i += benchSecretEvery {
		if strings.Contains(chunks[0], a[i]) {
			inFirstChunk++
		}
		for _, c := range chunks {
			if strings.Contains(c, a[i]) {
				foundSecrets++
				break
			}
		}
	}
	if foundSecrets != benchLineCount/benchSecretEvery {
		t.Errorf("found %d secret lines across chunks, want %d", foundSecrets, benchLineCount/benchSecretEvery)
	}
	if inFirstChunk >= foundSecrets {
		t.Errorf("all %d secrets were in chunk 0; expected them spread across chunks", inFirstChunk)
	}

	wantSizes := map[string]int{
		"64KB-pass":      64 * 1024,
		"64KB-eyJ":       64 * 1024,
		"64KB-key=":      64 * 1024,
		"64KB-password=": 64 * 1024,
		"1MB-json":       1048338,
	}
	gotCases := makeWorstCases()
	if len(gotCases) != len(wantSizes) {
		t.Fatalf("got %d worst cases, want %d", len(gotCases), len(wantSizes))
	}
	for _, w := range gotCases {
		want, ok := wantSizes[w.Name]
		if !ok {
			t.Errorf("unexpected worst case %q", w.Name)
			continue
		}
		if len(w.Text) != want {
			t.Errorf("%s has %d bytes, want %d", w.Name, len(w.Text), want)
		}
		if w.Name == "1MB-json" && !json.Valid([]byte(w.Text)) {
			t.Errorf("1MB-json is not valid JSON")
		}
	}
}

func TestRunSpeedBenchVisitsAllChunks(t *testing.T) {
	lines := generateLogSample()
	chunks := make64KBChunks(lines)

	seen := make(map[string]int, len(chunks))
	tool := compare.Tool{
		Name: "noop",
		Text: func(s string) (string, error) {
			if len(s) > 1024 {
				seen[s]++
			}
			return s, nil
		},
	}

	res := runSpeedBench(tool, lines, chunks)
	totalChunkBytes := 0
	for i, c := range chunks {
		totalChunkBytes += len(c)
		if seen[c] == 0 {
			t.Errorf("chunk %d was never benchmarked", i)
		}
	}
	if res.ChunkBytes != totalChunkBytes {
		t.Errorf("ChunkBytes = %d, want %d", res.ChunkBytes, totalChunkBytes)
	}
	if res.ChunkNs <= 0 || res.ChunkMBPerSec <= 0 {
		t.Errorf("expected positive chunk speed metrics, got %+v", res)
	}
}
