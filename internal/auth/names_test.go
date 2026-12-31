package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func grantName(t *testing.T, tokens *Tokens, subject, id string) string {
	t.Helper()
	for _, g := range tokens.Grants(subject) {
		if g.ID == id {
			return g.Name
		}
	}
	t.Fatalf("grant %s not listed", id)
	return ""
}

// A name given at approval and changed later follows the grant through every
// refresh, and leaves with it when it is revoked.
func TestGrantNameFollowsTheGrant(t *testing.T) {
	clock := newTestClock()
	tokens := NewTokens(WithClock(clock.Now))
	grant := testGrant()
	grant.Name = "Work"
	issued := mustIssue(t, tokens, grant)
	subject := grant.Identity.Subject
	if got := grantName(t, tokens, subject, issued.GrantID()); got != "Work" {
		t.Fatalf("name after approval = %q, want Work", got)
	}

	if err := tokens.RenameGrant(subject, issued.GrantID(), "  Personal "); err != nil {
		t.Fatalf("RenameGrant: %v", err)
	}
	rotated, redeemed := rotate(t, tokens, issued)
	if redeemed.Grant.Name != "" {
		t.Errorf("redeemed grant carries the name %q, which only Grants reports", redeemed.Grant.Name)
	}
	if got := grantName(t, tokens, subject, rotated.GrantID()); got != "Personal" {
		t.Errorf("name after rename and refresh = %q, want Personal", got)
	}

	if err := tokens.RenameGrant(subject, issued.GrantID(), ""); err != nil {
		t.Fatalf("RenameGrant clearing the name: %v", err)
	}
	if got := grantName(t, tokens, subject, issued.GrantID()); got != "" {
		t.Errorf("cleared name = %q", got)
	}

	if err := tokens.RenameGrant(subject, issued.GrantID(), "Work"); err != nil {
		t.Fatalf("RenameGrant: %v", err)
	}
	if err := tokens.RevokeGrant(issued.GrantID()); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	if got := tokens.names.get(issued.GrantID()); got != "" {
		t.Errorf("revoked grant kept its name %q", got)
	}
}

// No claim of the identity that policy matches against is the grant's name.
func TestGrantNameNeverReachesTheCaller(t *testing.T) {
	tokens := NewTokens(WithClock(newTestClock().Now))
	grant := testGrant()
	grant.Name = "Work"
	issued := mustIssue(t, tokens, grant)
	identity, err := tokens.Verify(t.Context(), issued.AccessToken, testResource)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	for claim, value := range identity.Claims {
		if value == "Work" {
			t.Errorf("claim %s carries the grant's name", claim)
		}
	}
}

func TestRenameGrantRefusals(t *testing.T) {
	tokens := NewTokens(WithClock(newTestClock().Now))
	grant := testGrant()
	issued := mustIssue(t, tokens, grant)
	for _, tc := range []struct {
		name    string
		subject string
		id      string
		label   string
		want    error
	}{
		{name: "another person's grant", subject: "999", id: issued.GrantID(), label: "Mine now", want: ErrGrantNotFound},
		{name: "unknown grant", subject: grant.Identity.Subject, id: "nope", label: "Work", want: ErrGrantNotFound},
		{name: "control character", subject: grant.Identity.Subject, id: issued.GrantID(), label: "Work\nPersonal", want: ErrInvalidGrantName},
		{name: "too long", subject: grant.Identity.Subject, id: issued.GrantID(), label: strings.Repeat("w", MaxGrantNameLength+1), want: ErrInvalidGrantName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tokens.RenameGrant(tc.subject, tc.id, tc.label); !errors.Is(err, tc.want) {
				t.Errorf("RenameGrant = %v, want %v", err, tc.want)
			}
			if got := grantName(t, tokens, grant.Identity.Subject, issued.GrantID()); got != "" {
				t.Errorf("refused rename left the name %q", got)
			}
		})
	}
}

// A restart keeps a live grant's name, and the file drops the name of a grant
// whose tokens have all expired.
func TestGrantNameSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	before := stateTokens(t, path, clock, &log)
	grant := testGrant()
	grant.Name = "Work"
	live := mustIssue(t, before, grant)

	clock.Advance(time.Minute)
	after := stateTokens(t, path, clock, &log)
	if len(log.errs) > 0 {
		t.Fatalf("state errors: %v", log.errs)
	}
	if got := grantName(t, after, grant.Identity.Subject, live.GrantID()); got != "Work" {
		t.Errorf("name after restart = %q, want Work", got)
	}

	clock.Advance(DefaultRefreshTokenTTL)
	other := testGrant()
	other.Identity.Subject = "999"
	mustIssue(t, after, other)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"names"`) {
		t.Errorf("file kept the name of a grant that expired:\n%s", raw)
	}
}
