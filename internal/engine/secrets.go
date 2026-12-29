package engine

import (
	"errors"
	"strings"
	"unicode/utf8"
)

const (
	knownValue     = "known-value"
	MaxSecretBytes = 64 << 10
	MaxSecrets     = 100
)

// WithSecrets extends a copy of the rules. Keep values behind a pointer so
// formatting the enclosing Redactor doesn't print them, even with %#v.
func (r Rules) WithSecrets(values ...string) (Rules, error) {
	if len(values) == 0 {
		return r, nil
	}
	var unique []string
	seen := make(map[string]bool)
	total := 0
	if r.known != nil {
		for _, s := range r.known.values {
			seen[s] = true
			total += len(s)
			unique = append(unique, s)
		}
	}
	for _, s := range values {
		if len(s) > MaxSecretBytes {
			return Rules{}, errors.New("secret values exceed 64 KiB")
		}
		if seen[s] {
			continue
		}
		// JSON decoding replaces invalid bytes before matching, which
		// would silently change the spelling of a registered value.
		if !utf8.ValidString(s) {
			return Rules{}, errors.New("secret values must be valid UTF-8")
		}
		if len(s) < 3 || strings.ContainsAny(s, "\r\n") {
			return Rules{}, errors.New("secret values must be single-line strings of at least 3 bytes")
		}
		if strings.Contains(Marker, s) || strings.Contains(idPrefix, s) || IsMarker(s) {
			return Rules{}, errors.New("secret value conflicts with a redaction marker")
		}
		total += len(s)
		if len(unique) == MaxSecrets || total > MaxSecretBytes {
			return Rules{}, errors.New("at most 100 distinct secrets totaling 64 KiB")
		}
		seen[s] = true
		unique = append(unique, strings.Clone(s))
	}
	r.known = newSecrets(unique, total)
	return r, nil
}

// A sparse Aho-Corasick trie. Only the root needs a full byte table,
// since most bytes in a log don't start a secret. Each other node has
// one incoming byte and at most 100 children. Index zero is the root.
type secrets struct {
	values []string
	root   [256]int32
	nodes  []secretNode
}

type secretNode struct {
	b                    byte
	child, sibling, fail int32
	length               int32 // longest registered suffix, including this node
}

func newSecrets(values []string, total int) *secrets {
	m := &secrets{values: values, nodes: make([]secretNode, 1, total+1)}
	for _, s := range values {
		var at int32
		for i := range len(s) {
			b := s[i]
			next := m.child(at, b)
			if next == 0 {
				next = int32(len(m.nodes))
				m.nodes = append(m.nodes, secretNode{b: b, sibling: m.nodes[at].child})
				m.nodes[at].child = next
				if at == 0 {
					m.root[b] = next
				}
			}
			at = next
		}
		m.nodes[at].length = int32(len(s))
	}
	// Breadth first, so all shorter suffixes are ready.
	queue := make([]int32, 1, len(m.nodes))
	for i := 0; i < len(queue); i++ {
		at := queue[i]
		for j := m.nodes[at].child; j != 0; j = m.nodes[j].sibling {
			n := &m.nodes[j]
			if at != 0 {
				n.fail = m.advance(m.nodes[at].fail, n.b)
				n.length = max(n.length, m.nodes[n.fail].length)
			}
			queue = append(queue, j)
		}
	}
	return m
}

func (m *secrets) child(at int32, b byte) int32 {
	if at == 0 {
		return m.root[b]
	}
	for j := m.nodes[at].child; j != 0; j = m.nodes[j].sibling {
		if m.nodes[j].b == b {
			return j
		}
	}
	return 0
}

func (m *secrets) advance(at int32, b byte) int32 {
	for at != 0 {
		if next := m.child(at, b); next != 0 {
			return next
		}
		at = m.nodes[at].fail
	}
	return m.root[b]
}

// Matches arrive in end order. A long match can subsume several earlier
// spans. Fold those back immediately, keeping only disjoint findings.
func (m *secrets) find(s string, out []Finding, firstOnly bool) []Finding {
	base := len(out)
	var at int32
	for i := range len(s) {
		if at == 0 {
			at = m.root[s[i]]
			continue // no one-byte secrets
		}
		at = m.advance(at, s[i])
		n := int(m.nodes[at].length)
		if n == 0 {
			continue
		}
		start := i + 1 - n
		if inMarker(s, start, i+1) {
			continue
		}
		for len(out) > base && out[len(out)-1].End >= start {
			start = min(start, out[len(out)-1].Start)
			out = out[:len(out)-1]
		}
		out = append(out, Finding{Rule: knownValue, Start: start, End: i + 1})
		if firstOnly {
			break
		}
	}
	return out
}

func (m *secrets) contains(s string) bool {
	var buf [1]Finding
	if len(m.find(s, buf[:0], true)) != 0 {
		return true
	}
	plain, cuts, slashes := uncolored(s)
	if cuts != nil && len(m.find(plain, buf[:0], true)) != 0 {
		return true
	}
	if slashes {
		decoded, changes := decodeDelimiters(plain)
		return changes != nil && len(m.find(decoded, buf[:0], true)) != 0
	}
	return false
}

// Diagnostic protects metadata such as paths and user-supplied rule names.
func (r Rules) Diagnostic(s string) string {
	if r.known != nil && r.known.contains(s) {
		return Marker
	}
	return s
}
