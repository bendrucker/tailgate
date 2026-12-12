package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type errorLog struct{ errs []error }

func (l *errorLog) report(err error) { l.errs = append(l.errs, err) }

func stateTokens(t *testing.T, path string, clock *testClock, log *errorLog) *Tokens {
	t.Helper()
	return NewTokens(WithClock(clock.Now), WithStateFile(path, log.report))
}

// A restart keeps every live token: the access token still verifies, the
// refresh token still redeems, and a refresh token rotated before the restart
// is still caught as reuse after it.
func TestTokensStateSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	before := stateTokens(t, path, clock, &log)
	grant := testGrant()
	first := mustIssue(t, before, grant)
	redeemed, err := before.Redeem(first.RefreshToken, grant.ClientID, nil)
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	second := mustIssue(t, before, redeemed.Grant)

	clock.Advance(time.Minute)
	after := stateTokens(t, path, clock, &log)
	if len(log.errs) > 0 {
		t.Fatalf("state errors: %v", log.errs)
	}
	identity, err := after.Verify(t.Context(), second.AccessToken, testResource)
	if err != nil {
		t.Fatalf("access token after restart: %v", err)
	}
	if identity.Subject != grant.Identity.Subject || identity.Claims["name"] != "A Person" {
		t.Errorf("identity after restart = %+v", identity)
	}
	if _, err := after.Redeem(first.RefreshToken, grant.ClientID, nil); !errors.Is(err, ErrRefreshTokenLeaked) {
		t.Fatalf("rotated refresh token after restart: %v, want reuse", err)
	}
	if _, err := after.Verify(t.Context(), second.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("reuse after restart left the family's access token live: %v", err)
	}
}

// The file holds digests, so a copy of it yields nothing a client could
// present, and it is readable by its owner alone.
func TestTokensStateFileHoldsNoTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	tokens := stateTokens(t, path, clock, &log)
	issued := mustIssue(t, tokens, testGrant())

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	for name, token := range map[string]string{"access": issued.AccessToken, "refresh": issued.RefreshToken} {
		if strings.Contains(string(raw), token) {
			t.Errorf("state file holds the %s token", name)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat state file: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("state file mode = %o, want 600", mode)
	}
}

// A revocation is written too, so a grant revoked before a restart stays
// revoked after it, and the redemption that raced it cannot issue.
func TestTokensRevocationSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	before := stateTokens(t, path, clock, &log)
	grant := testGrant()
	issued := mustIssue(t, before, grant)
	redeemed, err := before.Redeem(issued.RefreshToken, grant.ClientID, nil)
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	before.RevokeGrant(issued.GrantID())

	after := stateTokens(t, path, clock, &log)
	if _, err := after.Issue(redeemed.Grant); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Issue for a grant revoked before the restart = %v, want ErrInvalidToken", err)
	}
	if grants := after.Grants(grant.Identity.Subject); len(grants) != 0 {
		t.Errorf("revoked grant still listed: %+v", grants)
	}
}

// A file whose mode lets others read it is refused unread, and the tables
// start empty.
func TestTokensStateFileRefusedWhenReadableByOthers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	issued := mustIssue(t, stateTokens(t, path, clock, &log), testGrant())
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	after := stateTokens(t, path, clock, &log)
	if len(log.errs) != 1 {
		t.Fatalf("errors = %v, want the mode refusal", log.errs)
	}
	if _, err := after.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("token from a refused file verified: %v", err)
	}
}

func TestTokensStateFileRefusesOtherVersions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	if err := os.WriteFile(path, []byte(`{"version":2}`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	var log errorLog
	stateTokens(t, path, newTestClock(), &log)
	if len(log.errs) != 1 || !strings.Contains(log.errs[0].Error(), "version 2") {
		t.Errorf("errors = %v, want a version refusal", log.errs)
	}
}

// Tokens that expired while tailgate was stopped are not restored.
func TestTokensStateDropsWhatExpiredWhileStopped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	grant := testGrant()
	issued := mustIssue(t, stateTokens(t, path, clock, &log), grant)

	clock.Advance(DefaultAccessTokenTTL)
	after := stateTokens(t, path, clock, &log)
	if _, err := after.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("expired access token verified after restart: %v", err)
	}
	if _, err := after.Redeem(issued.RefreshToken, grant.ClientID, nil); err != nil {
		t.Errorf("live refresh token after restart: %v", err)
	}
}
