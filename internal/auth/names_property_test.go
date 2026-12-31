package auth

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"hegel.dev/go/hegel"
)

// A name ParseGrantName accepts parses to itself, and one hostile twist to it,
// a control character or a run past the limit, is refused.
func TestParseGrantNameProperties(t *testing.T) {
	// Letters, marks, numbers, punctuation, symbols, and spaces: what
	// unicode.IsPrint accepts.
	printable := hegel.Text().Categories([]string{"L", "M", "N", "P", "S", "Zs"}).MaxSize(MaxGrantNameLength)
	hegel.Test(t, func(ht *hegel.T) {
		raw := hegel.Draw(ht, printable)
		name, err := ParseGrantName(raw)
		if err != nil {
			ht.Fatalf("ParseGrantName(%q) = %v", raw, err)
		}
		if name != strings.TrimSpace(name) || utf8.RuneCountInString(name) > MaxGrantNameLength {
			ht.Fatalf("ParseGrantName(%q) = %q, not trimmed or too long", raw, name)
		}
		if again, err := ParseGrantName(name); err != nil || again != name {
			ht.Fatalf("ParseGrantName(%q) = %q, %v, want it unchanged", name, again, err)
		}

		var hostile string
		switch hegel.Draw(ht, hegel.SampledFrom([]string{"control character", "too long"})) {
		case "control character":
			control := hegel.Draw(ht, hegel.SampledFrom([]string{"\x00", "\n", "\r", "\x1b", "\u2028", "\u202e", "\x7f"}))
			runes := []rune(name)
			at := hegel.Draw(ht, hegel.Integers(0, len(runes)))
			hostile = "x" + string(runes[:at]) + control + string(runes[at:]) + "x"
		case "too long":
			hostile = name + strings.Repeat("x", MaxGrantNameLength+1-utf8.RuneCountInString(name))
		}
		if _, err := ParseGrantName(hostile); !errors.Is(err, ErrInvalidGrantName) {
			ht.Fatalf("ParseGrantName(%q) = %v, want ErrInvalidGrantName", hostile, err)
		}
	})
}
