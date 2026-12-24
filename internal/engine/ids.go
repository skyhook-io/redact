package engine

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// IDKey is shared by the streams of one redactor. Treat it as immutable.
// A nil key keeps the default marker and does no hashing.
type IDKey [32]byte

func NewIDKey() *IDKey {
	var key IDKey
	rand.Read(key[:])
	return &key
}

const (
	idPrefix = "[REDACTED-"
	idBytes  = 8
	idSize   = len(idPrefix) + 2*idBytes + 1
)

func (key *IDKey) marker(value string) string {
	if key == nil {
		return Marker
	}
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(value))
	var digest [sha256.Size]byte
	sum := mac.Sum(digest[:0])
	return idPrefix + hex.EncodeToString(sum[:idBytes]) + "]"
}

// markerLen lets scanners step past a complete marker as one token, even
// inside a list. Never skip an arbitrary suffix.
func markerLen(s string) int {
	if strings.HasPrefix(s, Marker) {
		return len(Marker)
	}
	if len(s) >= idSize && s[idSize-1] == ']' && strings.HasPrefix(s, idPrefix) {
		for i := len(idPrefix); i < idSize-1; i++ {
			if c := s[i]; !isDigit(c) && (c < 'a' || c > 'f') {
				return 0
			}
		}
		return idSize
	}
	return 0
}

// IsMarker recognizes exactly one complete replacement, with or without an ID.
func IsMarker(s string) bool {
	return s == Marker || len(s) == idSize && markerLen(s) == idSize
}
