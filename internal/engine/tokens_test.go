package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/skyhook-io/redact/internal/engine/tokengen"
)

// The password hash rule is separate from the service catalog.
func serviceTokens() []*token {
	rules := tokenRules()
	var formats []*token
	for i := range rules {
		if rules[i].id != "password-hash" {
			formats = append(formats, &rules[i])
		}
	}
	return formats
}

// Compare the decoded table with the original definitions. This also checks
// freshness without depending on the Go formatter or checkout line endings.
func TestTokenMetadata(t *testing.T) {
	const regenerate = "run go generate ./internal/engine"
	if tokengen.MinAnchor != minAnchor {
		t.Fatal("index and generator disagree about minimum anchor length")
	}
	if !slices.Equal(strings.Split(telegramPrefixes, " "), tokengen.TelegramAnchors()) {
		t.Error("stale Telegram anchors, " + regenerate)
	}
	rules, want := tokenRules(), tokengen.Rules()
	if len(rules) != len(want) {
		t.Fatalf("got %d rules, want %d, %s", len(rules), len(want), regenerate)
	}
	for i, r := range want {
		got := &rules[i]
		if got.id != r.ID || got.pattern != r.Pattern || !slices.Equal(got.anchors, r.Anchors) ||
			got.min != r.Min || got.before != r.Before ||
			got.common != r.Common || got.mixed != r.Mixed || got.ending != r.Ending || got.exact != r.Exact {
			t.Errorf("metadata for %s differs from source, %s", r.ID, regenerate)
		}
	}
}
