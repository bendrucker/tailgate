package auth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
)

const testResource = "https://gate.example.ts.net/mcp/docs"

func testGrant() Grant {
	return Grant{
		Identity: Identity{
			Subject: "12345",
			Email:   "person@example.com",
			Claims:  map[string]any{"name": "A Person", "groups": []any{"admins"}},
		},
		ClientID: "https://client.example.com/oauth/client",
		Resource: testResource,
	}
}

type testClock struct {
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Unix(1_800_000_000, 0)}
}

func (c *testClock) Now() time.Time { return c.now }

func (c *testClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

func mustIssue(t *testing.T, tokens *Tokens, g Grant) Issued {
	t.Helper()
	issued, err := tokens.Issue(g)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return issued
}

func TestTokensIssueAndVerify(t *testing.T) {
	clock := newTestClock()
	tokens := NewTokens(WithClock(clock.Now))
	issued := mustIssue(t, tokens, testGrant())

	if issued.ExpiresIn != DefaultAccessTokenTTL {
		t.Errorf("ExpiresIn = %v, want %v", issued.ExpiresIn, DefaultAccessTokenTTL)
	}
	if issued.AccessToken == issued.RefreshToken {
		t.Fatal("access and refresh tokens are the same string")
	}
	for _, token := range []string{issued.AccessToken, issued.RefreshToken} {
		if err := validateTokenSyntax(token); err != nil {
			t.Errorf("minted token %q fails syntax: %v", token, err)
		}
		if len(token) != 43 {
			t.Errorf("minted token is %d characters, want 43", len(token))
		}
	}

	id, err := tokens.Verify(t.Context(), issued.AccessToken, testResource)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	want := Identity{
		Subject: "12345",
		Email:   "person@example.com",
		Claims: map[string]any{
			"name":      "A Person",
			"sub":       "12345",
			"email":     "person@example.com",
			"client_id": "https://client.example.com/oauth/client",
			"aud":       testResource,
			"iat":       clock.now.Unix(),
			"exp":       clock.now.Add(DefaultAccessTokenTTL).Unix(),
		},
	}
	if diff := cmp.Diff(want, id); diff != "" {
		t.Errorf("identity mismatch (-want +got):\n%s", diff)
	}
}

func TestTokensVerifyRefusals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		token    func(tokens *Tokens, issued Issued) string
		resource string
		advance  time.Duration
		want     error
		check    error
	}{
		{
			name:     "unknown token",
			token:    func(*Tokens, Issued) string { return newToken() },
			resource: testResource,
			want:     ErrInvalidToken,
			check:    ErrUnknownToken,
		},
		{
			name:     "refresh token as a bearer",
			token:    func(_ *Tokens, issued Issued) string { return issued.RefreshToken },
			resource: testResource,
			want:     ErrInvalidToken,
			check:    ErrUnknownToken,
		},
		{
			name:     "expired access token",
			token:    func(_ *Tokens, issued Issued) string { return issued.AccessToken },
			resource: testResource,
			advance:  DefaultAccessTokenTTL,
			want:     ErrInvalidToken,
			check:    ErrTokenExpired,
		},
		{
			name:     "access token forgotten since it expired",
			token:    func(_ *Tokens, issued Issued) string { return issued.AccessToken },
			resource: testResource,
			advance:  DefaultAccessTokenTTL + endedTokenMemory,
			want:     ErrInvalidToken,
			check:    ErrUnknownToken,
		},
		{
			name: "token of a revoked grant",
			token: func(tokens *Tokens, issued Issued) string {
				_ = tokens.RevokeGrant(issued.GrantID())
				return issued.AccessToken
			},
			resource: testResource,
			want:     ErrInvalidToken,
			check:    ErrGrantRevoked,
		},
		{
			name: "expired token of a revoked grant",
			token: func(tokens *Tokens, issued Issued) string {
				_ = tokens.RevokeGrant(issued.GrantID())
				return issued.AccessToken
			},
			resource: testResource,
			advance:  DefaultAccessTokenTTL,
			want:     ErrInvalidToken,
			check:    ErrGrantRevoked,
		},
		{
			name:     "another resource",
			token:    func(_ *Tokens, issued Issued) string { return issued.AccessToken },
			resource: "https://gate.example.ts.net/mcp/other",
			want:     ErrInvalidToken,
			check:    ErrWrongResource,
		},
		{
			name:     "resource differing by trailing slash",
			token:    func(_ *Tokens, issued Issued) string { return issued.AccessToken },
			resource: testResource + "/",
			want:     ErrInvalidToken,
			check:    ErrWrongResource,
		},
		{
			name:     "empty token",
			token:    func(*Tokens, Issued) string { return "" },
			resource: testResource,
			want:     ErrInvalidToken,
			check:    ErrMalformedToken,
		},
		{
			name:     "token with a control byte",
			token:    func(*Tokens, Issued) string { return "abc\ndef" },
			resource: testResource,
			want:     ErrInvalidToken,
			check:    ErrMalformedToken,
		},
		{
			name:     "token beyond the length limit",
			token:    func(*Tokens, Issued) string { return strings.Repeat("a", maxTokenLength+1) },
			resource: testResource,
			want:     ErrInvalidToken,
			check:    ErrMalformedToken,
		},
		{
			name:     "no resource to check against",
			token:    func(_ *Tokens, issued Issued) string { return issued.AccessToken },
			resource: "",
			want:     ErrUnavailable,
			check:    ErrUnavailable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newTestClock()
			tokens := NewTokens(WithClock(clock.Now))
			issued := mustIssue(t, tokens, testGrant())
			clock.Advance(tc.advance)

			_, err := tokens.Verify(t.Context(), tc.token(tokens, issued), tc.resource)
			if !errors.Is(err, tc.want) || !errors.Is(err, tc.check) {
				t.Errorf("Verify error = %v, want %v from %v", err, tc.want, tc.check)
			}
		})
	}
}

func TestTokensRefreshRotates(t *testing.T) {
	clock := newTestClock()
	tokens := NewTokens(WithClock(clock.Now))
	grant := testGrant()
	first := mustIssue(t, tokens, grant)

	second, err := tokens.Refresh(first.RefreshToken, grant.ClientID, nil)
	if err != nil {
		t.Fatalf("Refresh refused a fresh refresh token: %v", err)
	}
	if diff := cmp.Diff(grant, second.Grant, cmpopts.IgnoreUnexported(Grant{})); diff != "" {
		t.Errorf("refreshed grant mismatch (-want +got):\n%s", diff)
	}
	if second.Untracked {
		t.Error("the consumed token went unrecorded with the table empty")
	}
	if second.GrantID() != first.GrantID() {
		t.Errorf("Refresh moved the pair to grant %q, want %q", second.GrantID(), first.GrantID())
	}
	for name, token := range map[string]string{"first": first.AccessToken, "second": second.AccessToken} {
		if _, err := tokens.Verify(t.Context(), token, testResource); err != nil {
			t.Errorf("the %s access token does not verify after a refresh: %v", name, err)
		}
	}
	if _, err := tokens.Refresh(first.RefreshToken, grant.ClientID, nil); !errors.Is(err, ErrRefreshTokenLeaked) {
		t.Errorf("Refresh of a rotated token = %v, want ErrRefreshTokenLeaked", err)
	}
	if _, err := tokens.Verify(t.Context(), second.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("reuse of a rotated token left its family's access token working: %v", err)
	}
}

func TestTokensRefreshRefusals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		token    func(issued Issued) string
		clientID string
		advance  time.Duration
	}{
		{
			name:     "another client",
			token:    func(issued Issued) string { return issued.RefreshToken },
			clientID: "https://other.example.com/client",
		},
		{
			name:     "expired refresh token",
			token:    func(issued Issued) string { return issued.RefreshToken },
			clientID: testGrant().ClientID,
			advance:  DefaultRefreshTokenTTL,
		},
		{
			name:     "access token as a refresh token",
			token:    func(issued Issued) string { return issued.AccessToken },
			clientID: testGrant().ClientID,
		},
		{
			name:     "malformed token",
			token:    func(Issued) string { return "not a token" },
			clientID: testGrant().ClientID,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newTestClock()
			tokens := NewTokens(WithClock(clock.Now))
			issued := mustIssue(t, tokens, testGrant())
			clock.Advance(tc.advance)

			if _, err := tokens.Refresh(tc.token(issued), tc.clientID, nil); !errors.Is(err, ErrInvalidToken) {
				t.Errorf("Refresh = %v, want %v", err, ErrInvalidToken)
			}
		})
	}
}

// A refresh token presented by the wrong client is treated as leaked, so the
// rightful client cannot redeem it afterwards either, and the access token
// issued beside it stops verifying.
func TestTokensRefreshByAnotherClientRevokesTheFamily(t *testing.T) {
	tokens := NewTokens()
	grant := testGrant()
	issued := mustIssue(t, tokens, grant)

	if _, err := tokens.Refresh(issued.RefreshToken, "https://other.example.com/client", nil); !errors.Is(err, ErrRefreshTokenLeaked) {
		t.Fatalf("Refresh by another client = %v, want %v", err, ErrRefreshTokenLeaked)
	}
	if _, err := tokens.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("the access token survived its refresh token leaking: %v", err)
	}
	if _, err := tokens.Refresh(issued.RefreshToken, grant.ClientID, nil); !errors.Is(err, ErrRefreshTokenLeaked) {
		t.Errorf("the rightful client's later presentation = %v, want %v", err, ErrRefreshTokenLeaked)
	}
}

// Whoever redeems a stolen refresh token first gets a lineage of their own.
// The rightful client presenting the rotated token is the only sign of it, so
// that presentation revokes every token the grant produced, the thief's
// newer pairs included, and leaves other grants alone.
func TestTokensReuseRevokesTheFamily(t *testing.T) {
	tokens := NewTokens()
	grant := testGrant()
	stolen := mustIssue(t, tokens, grant)
	other := mustIssue(t, tokens, grant)

	thief, err := tokens.Refresh(stolen.RefreshToken, grant.ClientID, nil)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	latest, err := tokens.Refresh(thief.RefreshToken, grant.ClientID, nil)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	if _, err := tokens.Refresh(stolen.RefreshToken, grant.ClientID, nil); !errors.Is(err, ErrRefreshTokenLeaked) {
		t.Fatalf("reuse = %v, want %v", err, ErrRefreshTokenLeaked)
	}
	for name, token := range map[string]string{"original": stolen.AccessToken, "rotated": thief.AccessToken, "latest": latest.AccessToken} {
		if _, err := tokens.Verify(t.Context(), token, testResource); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s access token survived reuse: %v", name, err)
		}
	}
	if _, err := tokens.Refresh(latest.RefreshToken, grant.ClientID, nil); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("latest refresh token survived reuse: %v", err)
	}
	if _, err := tokens.Verify(t.Context(), other.AccessToken, testResource); err != nil {
		t.Errorf("another grant's access token was revoked: %v", err)
	}
	if _, err := tokens.Refresh(other.RefreshToken, grant.ClientID, nil); err != nil {
		t.Errorf("another grant's refresh token was revoked: %v", err)
	}
}

func constantTTL(d time.Duration) func(string) time.Duration {
	return func(string) time.Duration { return d }
}

// With no family lifetime a grant lasts while its client keeps refreshing, and
// an idle one still ends with its refresh token.
func TestTokensWithoutFamilyLifetime(t *testing.T) {
	const day = 24 * time.Hour
	clock := newTestClock()
	tokens := NewTokens(WithClock(clock.Now), WithRefreshTokenTTL(constantTTL(10*day)), WithRefreshFamilyLifetime(0))
	grant := testGrant()
	issued := mustIssue(t, tokens, grant)
	for range 50 {
		clock.Advance(9 * day)
		refreshed, err := tokens.Refresh(issued.RefreshToken, grant.ClientID, nil)
		if err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		issued = refreshed.Issued
	}
	clock.Advance(10 * day)
	if _, err := tokens.Refresh(issued.RefreshToken, grant.ClientID, nil); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Refresh of an idle grant = %v, want %v", err, ErrInvalidToken)
	}
}

// Rotation renews a refresh token's lifetime, but never past the family's.
func TestTokensFamilyLifetimeCapsRotation(t *testing.T) {
	const day = 24 * time.Hour
	clock := newTestClock()
	tokens := NewTokens(WithClock(clock.Now), WithRefreshTokenTTL(constantTTL(10*day)), WithRefreshFamilyLifetime(25*day))
	grant := testGrant()
	issued := mustIssue(t, tokens, grant)

	for _, elapsed := range []string{"8 days", "16 days", "24 days"} {
		clock.Advance(8 * day)
		refreshed, err := tokens.Refresh(issued.RefreshToken, grant.ClientID, nil)
		if err != nil {
			t.Fatalf("Refresh after %s: %v", elapsed, err)
		}
		issued = refreshed.Issued
	}

	// Issued on day 24 with a ten-day TTL, the token would live to day 34.
	clock.Advance(day)
	_, err := tokens.Refresh(issued.RefreshToken, grant.ClientID, nil)
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("Refresh at the end of the family lifetime = %v, want %v", err, ErrInvalidToken)
	}
	if errors.Is(err, ErrRefreshTokenLeaked) {
		t.Error("an expired family read as a leak")
	}
}

// A consumed token is remembered only as long as it would have lived, after
// which presenting it is an ordinary expired token and revokes nothing.
func TestTokensForgetConsumedTokensAtTheirExpiry(t *testing.T) {
	clock := newTestClock()
	tokens := NewTokens(WithClock(clock.Now), WithRefreshFamilyLifetime(0))
	grant := testGrant()
	first := mustIssue(t, tokens, grant)

	clock.Advance(time.Hour)
	second, err := tokens.Refresh(first.RefreshToken, grant.ClientID, nil)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	clock.Advance(DefaultRefreshTokenTTL - time.Hour)
	_, err = tokens.Refresh(first.RefreshToken, grant.ClientID, nil)
	if !errors.Is(err, ErrInvalidToken) || errors.Is(err, ErrRefreshTokenLeaked) {
		t.Errorf("presenting an expired consumed token = %v, want a plain %v", err, ErrInvalidToken)
	}
	if _, err := tokens.Refresh(second.RefreshToken, grant.ClientID, nil); err != nil {
		t.Errorf("the live refresh token was revoked by an expired one: %v", err)
	}
}

// A full record of consumed tokens refuses new entries rather than evicting,
// so a lineage rotating in a loop cannot push out the record that would catch
// it. The token it could not record still redeems, and says so.
func TestTokensConsumedTableFullKeepsWhatItHolds(t *testing.T) {
	clock := newTestClock()
	tokens := NewTokens(WithClock(clock.Now), withConsumedTableSize(1))
	grant := testGrant()
	first := mustIssue(t, tokens, grant)
	second := mustIssue(t, tokens, grant)

	if refreshed, err := tokens.Refresh(first.RefreshToken, grant.ClientID, nil); err != nil || refreshed.Untracked {
		t.Fatalf("Refresh = %+v, %v, want a tracked redemption", refreshed, err)
	}
	refreshed, err := tokens.Refresh(second.RefreshToken, grant.ClientID, nil)
	if err != nil {
		t.Fatalf("Refresh with the table full: %v", err)
	}
	if !refreshed.Untracked {
		t.Error("a redemption the full table could not record was reported as tracked")
	}
	if _, err := tokens.Refresh(first.RefreshToken, grant.ClientID, nil); !errors.Is(err, ErrRefreshTokenLeaked) {
		t.Errorf("the recorded token's reuse = %v, want %v", err, ErrRefreshTokenLeaked)
	}

	clock.Advance(DefaultRefreshTokenTTL)
	third := mustIssue(t, tokens, grant)
	if refreshed, err := tokens.Refresh(third.RefreshToken, grant.ClientID, nil); err != nil || refreshed.Untracked {
		t.Errorf("Refresh after the recorded token expired = %+v, %v, want a tracked redemption", refreshed, err)
	}
}

// rotate refreshes issued and returns the pair that replaces it.
func rotate(t *testing.T, tokens *Tokens, issued Issued) (Issued, Refreshed) {
	t.Helper()
	refreshed, err := tokens.Refresh(issued.RefreshToken, testGrant().ClientID, nil)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	return refreshed.Issued, refreshed
}

// One grant rotating in a loop fills its own share of the record and no more,
// so a token another grant rotates afterwards is still recorded and its replay
// still caught.
func TestTokensRotatingGrantLeavesRoomForOthers(t *testing.T) {
	const table, perGrant = 64, 8
	tokens := NewTokens(withConsumedTableSize(table), withConsumedPerGrant(perGrant))
	looping := mustIssue(t, tokens, testGrant())
	victim := mustIssue(t, tokens, testGrant())

	for i := range 10 * table {
		var refreshed Refreshed
		looping, refreshed = rotate(t, tokens, looping)
		if want := i >= perGrant; refreshed.Untracked != want {
			t.Fatalf("rotation %d: Untracked = %v, want %v", i, refreshed.Untracked, want)
		}
	}
	if got := tokens.consumed.len(); got != perGrant {
		t.Fatalf("record holds %d entries, want the looping grant's %d", got, perGrant)
	}

	fresh, refreshed := rotate(t, tokens, victim)
	if refreshed.Untracked {
		t.Fatal("the other grant's rotation went unrecorded")
	}
	if _, err := tokens.Refresh(victim.RefreshToken, testGrant().ClientID, nil); !errors.Is(err, ErrRefreshTokenLeaked) {
		t.Errorf("replay of the other grant's rotated token = %v, want %v", err, ErrRefreshTokenLeaked)
	}
	if _, err := tokens.Verify(t.Context(), fresh.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("the replayed grant's token still verifies: %v", err)
	}
	if _, err := tokens.Verify(t.Context(), looping.AccessToken, testResource); err != nil {
		t.Errorf("the looping grant was revoked by another's replay: %v", err)
	}
}

// Whoever redeems a stolen refresh token first holds the grant from then on.
// However often they rotate it, the entry for the stolen token stays, so the
// owner's next refresh still revokes the grant.
func TestTokensRotatingGrantCannotForgetItsOwnRecord(t *testing.T) {
	const perGrant = 4
	tokens := NewTokens(withConsumedPerGrant(perGrant))
	stolen := mustIssue(t, tokens, testGrant())

	thief, _ := rotate(t, tokens, stolen)
	for range 10 * perGrant {
		thief, _ = rotate(t, tokens, thief)
	}

	if _, err := tokens.Refresh(stolen.RefreshToken, testGrant().ClientID, nil); !errors.Is(err, ErrRefreshTokenLeaked) {
		t.Fatalf("the owner's refresh = %v, want %v", err, ErrRefreshTokenLeaked)
	}
	if _, err := tokens.Verify(t.Context(), thief.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("the thief's token still verifies: %v", err)
	}
}

// A grant's share of the record frees as the tokens it recorded reach the
// expiry they would have had.
func TestTokensConsumedShareFreesAtExpiry(t *testing.T) {
	clock := newTestClock()
	tokens := NewTokens(WithClock(clock.Now), WithRefreshFamilyLifetime(0), withConsumedPerGrant(1))
	issued := mustIssue(t, tokens, testGrant())

	issued, redeemed := rotate(t, tokens, issued)
	if redeemed.Untracked {
		t.Fatal("the first rotation went unrecorded")
	}
	clock.Advance(time.Hour)
	issued, redeemed = rotate(t, tokens, issued)
	if !redeemed.Untracked {
		t.Fatal("a rotation past the grant's share was recorded")
	}
	clock.Advance(DefaultRefreshTokenTTL - time.Hour)
	if _, redeemed = rotate(t, tokens, issued); redeemed.Untracked {
		t.Error("a rotation went unrecorded after the grant's recorded token expired")
	}
}

// A state file written without the per-grant bound can hold more of one grant
// than the bound allows. Every entry is kept, since each one is a replay that
// would otherwise go uncaught after the restart.
func TestConsumedTokensRestorePastAGrantsShare(t *testing.T) {
	now := newTestClock().Now()
	expires := now.Add(time.Hour)
	record := newConsumedTokens(8, 2)
	for _, digest := range []string{"a", "b", "c", "d"} {
		if !record.restore(digest, "grant", expires, now) {
			t.Fatalf("restore refused %q", digest)
		}
	}
	if record.add("e", "grant", expires, now) {
		t.Error("add recorded an entry for a grant already past its share")
	}
	if !record.add("f", "other", expires, now) {
		t.Error("add refused another grant with the record half empty")
	}
	for _, digest := range []string{"a", "b", "c", "d"} {
		if family, ok := record.family(digest, now); !ok || family != "grant" {
			t.Errorf("family(%q) = %q, %v, want the restored entry", digest, family, ok)
		}
	}
	for _, digest := range []string{"g", "h", "i"} {
		record.restore(digest, "grant", expires, now)
	}
	if record.restore("j", "grant", expires, now) || record.len() != 8 {
		t.Errorf("restore went past the record's own bound: %d entries", record.len())
	}
}

// A refusal the caller raises for the request's own parameters is not a leak,
// so the token stays redeemable once the request is corrected.
func TestTokensRefreshRefusedByCallerKeepsTheToken(t *testing.T) {
	tokens := NewTokens()
	grant := testGrant()
	issued := mustIssue(t, tokens, grant)
	refusal := errors.New("resource not granted")

	_, err := tokens.Refresh(issued.RefreshToken, grant.ClientID, func(Grant) error { return refusal })
	if !errors.Is(err, refusal) {
		t.Fatalf("Refresh = %v, want the caller's refusal", err)
	}
	if errors.Is(err, ErrInvalidToken) {
		t.Error("a caller's refusal must not read as an invalid token")
	}
	if _, err := tokens.Refresh(issued.RefreshToken, grant.ClientID, nil); err != nil {
		t.Errorf("the token was consumed by a refused request: %v", err)
	}
}

func TestTokensRevoke(t *testing.T) {
	tokens := NewTokens()
	grant := testGrant()
	issued := mustIssue(t, tokens, grant)
	if err := tokens.RevokeGrant(issued.GrantID()); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}

	if _, err := tokens.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("revoked access token verified: %v", err)
	}
	if _, err := tokens.Refresh(issued.RefreshToken, grant.ClientID, nil); err == nil {
		t.Error("revoked refresh token redeemed")
	}
	if err := tokens.RevokeGrant(""); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
}

// A code replay can arrive after the client has refreshed, so revoking what
// the code issued has to reach the pairs those refreshes rotated in, and must
// not touch another grant's tokens.
func TestTokensRevokeReachesRotatedTokens(t *testing.T) {
	tokens := NewTokens()
	grant := testGrant()
	first := mustIssue(t, tokens, grant)
	second, err := tokens.Refresh(first.RefreshToken, grant.ClientID, nil)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	other := mustIssue(t, tokens, grant)

	if err := tokens.RevokeGrant(first.GrantID()); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}

	for name, token := range map[string]string{"first": first.AccessToken, "rotated": second.AccessToken} {
		if _, err := tokens.Verify(t.Context(), token, testResource); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s access token survived revocation: %v", name, err)
		}
	}
	if _, err := tokens.Refresh(second.RefreshToken, grant.ClientID, nil); err == nil {
		t.Error("rotated refresh token survived revocation")
	}
	if _, err := tokens.Verify(t.Context(), other.AccessToken, testResource); err != nil {
		t.Errorf("another grant's access token was revoked: %v", err)
	}
	if _, err := tokens.Refresh(other.RefreshToken, grant.ClientID, nil); err != nil {
		t.Errorf("another grant's refresh token was revoked: %v", err)
	}
}

// The tables hold the grant for the token's remaining life and hand a copy to
// every caller, so a caller that reaches into a nested container would
// otherwise rewrite what the next request sees.
func TestTokensIsolateCallersFromTheTables(t *testing.T) {
	tokens := NewTokens()
	grant := testGrant()
	issued := mustIssue(t, tokens, grant)
	grant.Identity.Claims["name"] = "tampered"

	first, err := tokens.Verify(t.Context(), issued.AccessToken, testResource)
	if err != nil {
		t.Fatalf("first Verify: %v", err)
	}
	first.Claims["name"] = "tampered"
	first.Claims["sub"] = "tampered"

	second, err := tokens.Verify(t.Context(), issued.AccessToken, testResource)
	if err != nil {
		t.Fatalf("second Verify: %v", err)
	}
	for claim, want := range map[string]any{
		"sub":  "12345",
		"name": "A Person",
	} {
		if diff := cmp.Diff(want, second.Claims[claim]); diff != "" {
			t.Errorf("claim %q reached another caller's write (-want +got):\n%s", claim, diff)
		}
	}
}

func TestTokensStayBounded(t *testing.T) {
	tokens := NewTokens(withTableSizes(4, 2))
	var issued []Issued
	for range 10 {
		issued = append(issued, mustIssue(t, tokens, testGrant()))
	}
	if got := tokens.access.len(); got != 4 {
		t.Errorf("access table holds %d, want its bound of 4", got)
	}
	if got := tokens.refresh.len(); got != 2 {
		t.Errorf("refresh table holds %d, want its bound of 2", got)
	}
	if _, err := tokens.Verify(t.Context(), issued[0].AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("the oldest access token survived eviction: %v", err)
	}
	if _, err := tokens.Verify(t.Context(), issued[9].AccessToken, testResource); err != nil {
		t.Errorf("the newest access token was evicted: %v", err)
	}
}

func TestTokenSyntax(t *testing.T) {
	for _, tc := range []struct {
		name  string
		token string
		valid bool
	}{
		{name: "base64url token", token: newToken(), valid: true},
		{name: "base64 with padding", token: "abc+/def==", valid: true},
		{name: "empty", token: ""},
		{name: "space", token: "abc def"},
		{name: "newline", token: "abc\ndef"},
		{name: "non ascii", token: "abcé"},
		{name: "quote", token: `abc"def`},
		{name: "at the length limit", token: strings.Repeat("a", maxTokenLength), valid: true},
		{name: "past the length limit", token: strings.Repeat("a", maxTokenLength+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateTokenSyntax(tc.token)
			if tc.valid && err != nil {
				t.Errorf("validateTokenSyntax(%q) = %v, want nil", tc.token, err)
			}
			if !tc.valid && !errors.Is(err, ErrInvalidToken) {
				t.Errorf("validateTokenSyntax(%q) = %v, want %v", tc.token, err, ErrInvalidToken)
			}
			if err != nil && strings.Contains(err.Error(), tc.token) && tc.token != "" {
				t.Errorf("error %q echoes the token", err)
			}
		})
	}
}

// The rightful client's reuse can land between a thief's Redeem and the Issue
// that follows it. The revocation is recorded first, so the thief's Issue is
// refused and leaves no pair behind.
func TestTokensIssueRefusedAfterItsGrantIsRevoked(t *testing.T) {
	tokens := NewTokens()
	grant := testGrant()
	issued := mustIssue(t, tokens, grant)
	redeemed, err := tokens.redeem(issued.RefreshToken, grant.ClientID, nil)
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	if err := tokens.RevokeGrant(issued.GrantID()); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}

	if _, err := tokens.Issue(redeemed.Grant); !errors.Is(err, ErrInvalidToken) || !errors.Is(err, ErrGrantRevoked) {
		t.Fatalf("Issue after revocation = %v, want ErrInvalidToken wrapping ErrGrantRevoked", err)
	}
	if n := tokens.access.len() + tokens.refresh.len(); n != 0 {
		t.Errorf("revoked grant left %d tokens behind", n)
	}
	if _, err := tokens.Issue(grant); err != nil {
		t.Errorf("a new grant for the same person and client: %v", err)
	}
}

func TestTokensRevokeOwned(t *testing.T) {
	tokens := NewTokens()
	grant := testGrant()
	mine := mustIssue(t, tokens, grant)
	stranger := testGrant()
	stranger.Identity.Subject = "999"
	theirs := mustIssue(t, tokens, stranger)

	tests := []struct {
		name    string
		id      string
		wantErr error
	}{
		{name: "another subject's grant", id: theirs.GrantID(), wantErr: ErrGrantNotFound},
		{name: "empty id", id: "", wantErr: ErrGrantNotFound},
		{name: "unknown id", id: "nope", wantErr: ErrGrantNotFound},
		{name: "own grant", id: mine.GrantID()},
		{name: "own grant again", id: mine.GrantID(), wantErr: ErrGrantNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tokens.RevokeOwned(grant.Identity.Subject, tt.id)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("RevokeOwned = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil && got.ID != tt.id {
				t.Errorf("RevokeOwned returned grant %q, want %q", got.ID, tt.id)
			}
		})
	}
	if _, err := tokens.Verify(t.Context(), theirs.AccessToken, testResource); err != nil {
		t.Errorf("another subject's grant stopped verifying: %v", err)
	}
	if _, err := tokens.Verify(t.Context(), mine.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("a revoked grant still verifies: %v", err)
	}
}

func TestTokensGrants(t *testing.T) {
	clock := newTestClock()
	tokens := NewTokens(WithClock(clock.Now), WithRefreshFamilyLifetime(0))
	grant := testGrant()
	first := mustIssue(t, tokens, grant)
	clock.Advance(time.Minute)
	if _, err := tokens.Refresh(first.RefreshToken, grant.ClientID, nil); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	clock.Advance(time.Minute)
	newer := mustIssue(t, tokens, grant)
	stranger := testGrant()
	stranger.Identity.Subject = "999"
	mustIssue(t, tokens, stranger)

	start := newTestClock().now
	want := []GrantInfo{
		{ID: newer.GrantID(), ClientID: grant.ClientID, Resource: testResource, Approved: start.Add(2 * time.Minute), Refreshed: start.Add(2 * time.Minute), Expires: start.Add(2*time.Minute + DefaultRefreshTokenTTL)},
		{ID: first.GrantID(), ClientID: grant.ClientID, Resource: testResource, Approved: start, Refreshed: start.Add(time.Minute), Expires: start.Add(time.Minute + DefaultRefreshTokenTTL)},
	}
	if diff := cmp.Diff(want, tokens.Grants(grant.Identity.Subject)); diff != "" {
		t.Errorf("Grants (-want +got):\n%s", diff)
	}
}

// A grant's identity reaches policy only through the claims a rule can name,
// so whatever else the sign-in recorded, such as the node it came from or a
// scope an older build stored, never becomes a condition policy could match.
func TestGrantCallerKeepsOnlyMatchableClaims(t *testing.T) {
	grant := testGrant()
	grant.Identity.Claims["node"] = "laptop"
	grant.Identity.Claims["scope"] = "openid email"

	got := grant.Caller()
	want := Identity{
		Subject: "12345",
		Email:   "person@example.com",
		Claims: map[string]any{
			"sub":       "12345",
			"email":     "person@example.com",
			"name":      "A Person",
			"client_id": "https://client.example.com/oauth/client",
			"aud":       testResource,
		},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Caller mismatch (-want +got):\n%s", diff)
	}
}

func TestTokensHolders(t *testing.T) {
	clock := newTestClock()
	tokens := NewTokens(WithClock(clock.Now))
	grant := testGrant()
	mustIssue(t, tokens, grant)
	clock.Advance(time.Minute)
	renamed := testGrant()
	renamed.Identity.Claims["name"] = "Renamed"
	mustIssue(t, tokens, renamed)
	if err := tokens.EnrollPasskey(grant.Identity.Subject, testPasskey("one", 1)); err != nil {
		t.Fatal(err)
	}
	if err := tokens.EnrollPasskey("777", testPasskey("two", 1)); err != nil {
		t.Fatal(err)
	}

	want := []Holder{
		{Subject: grant.Identity.Subject, Email: grant.Identity.Email, Name: "Renamed", Passkeys: 1, Grants: 2},
		{Subject: "777", Passkeys: 1},
	}
	if diff := cmp.Diff(want, tokens.Holders()); diff != "" {
		t.Errorf("Holders (-want +got):\n%s", diff)
	}
}
