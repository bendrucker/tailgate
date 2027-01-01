package auth

import (
	"regexp"
	"testing"

	"hegel.dev/go/hegel"
)

// TestUserIDIsPinned holds the derivation still. Upstreams store these values,
// so a change that fails here cuts people off from their data.
func TestUserIDIsPinned(t *testing.T) {
	for _, tc := range []struct {
		name     string
		subject  string
		expected string
	}{
		{name: "tailnet user ID", subject: "12345", expected: "924d3125c1061b3fac01411a0d3a3e73"},
		{name: "ID chosen in consent.people", subject: "you@example.com", expected: "eb5c3a668cf30d9b3316bb311a90e7bd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := (Identity{Subject: tc.subject}).UserID(); got != tc.expected {
				t.Errorf("UserID() = %q, want %q", got, tc.expected)
			}
		})
	}
}

// The ID is one safe path segment for any subject, and doesn't depend on the
// person's email or claims.
func TestUserIDProperties(t *testing.T) {
	format := regexp.MustCompile(`\A[0-9a-f]{32}\z`)
	hegel.Test(t, func(ht *hegel.T) {
		subject := hegel.Draw(ht, hegel.Text())
		id := Identity{Subject: subject}.UserID()
		if !format.MatchString(id) {
			ht.Fatalf("UserID() of %q = %q, want 32 lowercase hex characters", subject, id)
		}
		renamed := Identity{
			Subject: subject,
			Email:   hegel.Draw(ht, hegel.Text()),
			Claims:  map[string]any{"client_id": hegel.Draw(ht, hegel.Text())},
		}
		if got := renamed.UserID(); got != id {
			ht.Fatalf("UserID() of %q = %q with another email and client, want %q", subject, got, id)
		}
	})
}
