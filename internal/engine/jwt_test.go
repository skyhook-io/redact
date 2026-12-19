package engine

import (
	"strings"
	"testing"

	"github.com/skyhook-io/redact/internal/cases"
)

func TestJWTEdgeCases(t *testing.T) {
	realJWT, err := cases.Expand("{{jwt}}", "jwt-edge")
	if err != nil {
		t.Fatal(err)
	}
	appTok := "ghs_123456_" + realJWT

	tests := []struct {
		name  string
		input string
		want  string
		rule  string
	}{
		{
			name:  "short part1 before real jwt",
			input: "eyJabc." + realJWT,
			want:  "eyJabc." + Marker,
			rule:  "jwt",
		},
		{
			name:  "bad part2 before real jwt",
			input: "eyJaaaaaaaaaa.noteyJ " + realJWT,
			want:  "eyJaaaaaaaaaa.noteyJ " + Marker,
			rule:  "jwt",
		},
		{
			name:  "two parts before real jwt",
			input: "eyJaaaaaaaaaa.eyJbbbbbbbbbb " + realJWT,
			want:  "eyJaaaaaaaaaa.eyJbbbbbbbbbb " + Marker,
			rule:  "jwt",
		},
		{
			name:  "nested github-app-token right after hyphen",
			input: "ghs_99-" + appTok,
			want:  "ghs_99-" + Marker,
			rule:  "github-app-token",
		},
		{
			name:  "nested github-app-token after failed part2",
			input: "ghs_99_eyJaaaaaaaaaa." + appTok,
			want:  "ghs_99_eyJaaaaaaaaaa." + Marker,
			rule:  "github-app-token",
		},
		{
			name:  "long jwt over 2000 bytes",
			input: "v=" + "eyJ" + strings.Repeat("aB1", 300) + ".eyJ" + strings.Repeat("cD2", 300) + "." + strings.Repeat("eF3", 300),
			want:  "v=" + Marker,
			rule:  "jwt",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Text(tc.input); got != tc.want {
				t.Fatalf("Text(%q) = %q, want %q", tc.input, got, tc.want)
			}
			fs := Find(tc.input)
			if len(fs) != 1 || fs[0].Rule != tc.rule {
				t.Fatalf("Find(%q) = %+v, want 1 finding with rule %q", tc.input, fs, tc.rule)
			}
		})
	}
}
