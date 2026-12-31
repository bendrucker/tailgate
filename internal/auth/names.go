package auth

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// MaxGrantNameLength is the most characters a grant's name holds.
const MaxGrantNameLength = 40

// ErrInvalidGrantName means a name is too long or holds a character that
// isn't printable.
var ErrInvalidGrantName = errors.New("auth: invalid grant name")

// ParseGrantName trims a grant name a person typed and checks it is at most
// MaxGrantNameLength printable characters. An empty result clears the name.
func ParseGrantName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if !utf8.ValidString(name) {
		return "", fmt.Errorf("%w: not UTF-8", ErrInvalidGrantName)
	}
	if n := utf8.RuneCountInString(name); n > MaxGrantNameLength {
		return "", fmt.Errorf("%w: %d characters exceeds %d", ErrInvalidGrantName, n, MaxGrantNameLength)
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return "", fmt.Errorf("%w: unprintable character %U", ErrInvalidGrantName, r)
		}
	}
	return name, nil
}

// grantNames maps a grant's family to the name its person gave it. Nothing
// that decides access reads a name. Names live beside the token tables rather
// than in their entries because a refresh copies the grant into a new pair,
// and a rename racing that copy would be lost.
type grantNames struct {
	mu    sync.Mutex
	names map[string]string
}

func (n *grantNames) get(family string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.names[family]
}

func (n *grantNames) set(family, name string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if name == "" {
		delete(n.names, family)
		return
	}
	n.names[family] = name
}

// keep drops the name of every family not in live and returns the rest.
func (n *grantNames) keep(live map[string]bool) map[string]string {
	n.mu.Lock()
	defer n.mu.Unlock()
	kept := make(map[string]string, len(n.names))
	for family, name := range n.names {
		if !live[family] {
			delete(n.names, family)
			continue
		}
		kept[family] = name
	}
	return kept
}
