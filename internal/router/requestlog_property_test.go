package router

import (
	"strings"
	"testing"
	"unicode/utf8"

	"hegel.dev/go/hegel"
)

func TestBoundLoggedNeverExceedsItsLimit(t *testing.T) {
	// The marker names the original length, which the header limit keeps to
	// five digits.
	const marker = len("...[cut from 99999 bytes]")

	hegel.Test(t, func(ht *hegel.T) {
		s := hegel.Draw(ht, hegel.OneOf(
			hegel.Text().MaxSize(64),
			hegel.FromRegex(`[ -~]{0,64}`, true),
			hegel.Map(hegel.Binary(0, 64), func(b []byte) string { return string(b) }),
		))
		limit := hegel.Draw(ht, hegel.Integers(0, 80))

		got := boundLogged(s, limit)
		if len(s) <= limit {
			if got != s {
				ht.Fatalf("boundLogged(%q, %d) = %q, want it unchanged", s, limit, got)
			}
			return
		}
		if len(got) > limit+marker {
			ht.Fatalf("boundLogged(%q, %d) is %d bytes, want at most %d", s, limit, len(got), limit+marker)
		}
		kept, _, cut := strings.Cut(got, "...[cut from ")
		if !cut {
			ht.Fatalf("boundLogged(%q, %d) = %q, which does not say it was cut", s, limit, got)
		}
		if !strings.HasPrefix(s, kept) {
			ht.Fatalf("boundLogged(%q, %d) kept %q, which is not how the value starts", s, limit, kept)
		}
		if utf8.ValidString(s) && !utf8.ValidString(got) {
			ht.Fatalf("boundLogged(%q, %d) = %q, which splits a character", s, limit, got)
		}
	})
}
