package corpus

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strings"
	"sync"
)

// Label says what a harmless case looks like to a reader who cannot check
// whether a key is valid. It depends on the text alone, so it is the same for
// every tool.
type Label string

const (
	LabelNone       Label = ""           // not labelled yet
	LabelSecretlike Label = "secretlike" // a redactor may well hide it
	LabelPlain      Label = "plain"      // changing it is a mistake
	LabelPersonal   Label = "personal"
	LabelUnclear    Label = "unclear"
)

//go:embed labels.txt
var labelFile string

var labels = sync.OnceValue(func() map[string]Label {
	m := map[string]Label{}
	for line := range strings.Lines(labelFile) {
		if hash, label, ok := strings.Cut(strings.TrimSpace(line), " "); ok && hash != "#" {
			m[hash] = Label(label)
		}
	}
	return m
})

func labelOf(text string) Label {
	sum := sha256.Sum256([]byte(text))
	return labels()[hex.EncodeToString(sum[:5])]
}
