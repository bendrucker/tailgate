package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func mustHold(t *testing.T, tokens *Tokens, issued Issued) (context.Context, func()) {
	t.Helper()
	held, _, release, err := tokens.Hold(t.Context(), issued.AccessToken, testResource)
	if err != nil {
		t.Fatalf("Hold: %v", err)
	}
	t.Cleanup(release)
	return held, release
}

func TestHoldVerifiesLikeVerify(t *testing.T) {
	tokens := NewTokens()
	issued := mustIssue(t, tokens, testGrant())

	want, err := tokens.Verify(t.Context(), issued.AccessToken, testResource)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	held, got, release, err := tokens.Hold(t.Context(), issued.AccessToken, testResource)
	if err != nil {
		t.Fatalf("Hold: %v", err)
	}
	defer release()
	if got.Subject != want.Subject || got.Email != want.Email {
		t.Errorf("Hold identity = %+v, want %+v", got, want)
	}
	if held.Err() != nil {
		t.Errorf("held context ended with %v before any revocation", context.Cause(held))
	}

	for name, attempt := range map[string]struct {
		token, resource string
		want            error
	}{
		"unknown token":  {token: newToken(), resource: testResource, want: ErrInvalidToken},
		"refresh token":  {token: issued.RefreshToken, resource: testResource, want: ErrInvalidToken},
		"other resource": {token: issued.AccessToken, resource: testResource + "x", want: ErrInvalidToken},
		"no resource":    {token: issued.AccessToken, resource: "", want: ErrUnavailable},
	} {
		if _, _, _, err := tokens.Hold(t.Context(), attempt.token, attempt.resource); !errors.Is(err, attempt.want) {
			t.Errorf("%s: Hold error = %v, want %v", name, err, attempt.want)
		}
	}
	if got := tokens.inflight.held(); got != 1 {
		t.Errorf("requests held = %d, want only the one admitted", got)
	}
}

// TestRevocationEndsHeldRequests covers every way a grant is revoked: each one
// must reach the requests the grant has open, and none may reach another
// grant's.
func TestRevocationEndsHeldRequests(t *testing.T) {
	for name, revoke := range map[string]func(t *testing.T, tokens *Tokens, issued Issued){
		"revoked by id": func(t *testing.T, tokens *Tokens, issued Issued) {
			t.Helper()
			if err := tokens.RevokeGrant(issued.GrantID()); err != nil {
				t.Fatalf("RevokeGrant: %v", err)
			}
		},
		"refresh token reused": func(t *testing.T, tokens *Tokens, issued Issued) {
			t.Helper()
			if _, err := tokens.Redeem(issued.RefreshToken, testGrant().ClientID, nil); err != nil {
				t.Fatalf("Redeem: %v", err)
			}
			if _, err := tokens.Redeem(issued.RefreshToken, testGrant().ClientID, nil); !errors.Is(err, ErrRefreshTokenLeaked) {
				t.Fatalf("second Redeem error = %v, want ErrRefreshTokenLeaked", err)
			}
		},
		"refresh token presented by another client": func(t *testing.T, tokens *Tokens, issued Issued) {
			t.Helper()
			if _, err := tokens.Redeem(issued.RefreshToken, "https://other.example.com/client", nil); !errors.Is(err, ErrRefreshTokenLeaked) {
				t.Fatalf("Redeem error = %v, want ErrRefreshTokenLeaked", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			tokens := NewTokens()
			issued := mustIssue(t, tokens, testGrant())
			bystander := mustIssue(t, tokens, testGrant())

			first, _ := mustHold(t, tokens, issued)
			second, _ := mustHold(t, tokens, issued)
			other, _ := mustHold(t, tokens, bystander)

			revoke(t, tokens, issued)

			for _, held := range []context.Context{first, second} {
				select {
				case <-held.Done():
				default:
					t.Fatal("a request held under the revoked grant is still running")
				}
				if cause := context.Cause(held); !errors.Is(cause, ErrGrantRevoked) {
					t.Errorf("cause = %v, want ErrGrantRevoked", cause)
				}
			}
			if other.Err() != nil {
				t.Errorf("another grant's request ended with %v", context.Cause(other))
			}
			if _, _, _, err := tokens.Hold(t.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
				t.Errorf("Hold after revocation error = %v, want ErrInvalidToken", err)
			}
		})
	}
}

func TestHoldIsForgottenOnRelease(t *testing.T) {
	tokens := NewTokens()
	issued := mustIssue(t, tokens, testGrant())

	held, release := mustHold(t, tokens, issued)
	_, releaseOther := mustHold(t, tokens, issued)
	release()
	release()
	if got := tokens.inflight.held(); got != 1 {
		t.Fatalf("requests held after one release = %d, want 1", got)
	}
	if cause := context.Cause(held); errors.Is(cause, ErrGrantRevoked) {
		t.Errorf("a released request reports its grant revoked")
	}
	releaseOther()
	if got := tokens.inflight.held(); got != 0 {
		t.Fatalf("requests held after every release = %d, want 0", got)
	}

	// A revocation with nothing held, and a release after a revocation, both
	// leave the registry empty.
	_, release = mustHold(t, tokens, issued)
	if err := tokens.RevokeGrant(issued.GrantID()); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	release()
	if got := tokens.inflight.held(); got != 0 {
		t.Fatalf("requests held after revocation = %d, want 0", got)
	}
}

// TestHoldRacingRevocationNeverRunsOn starts requests while their grant is
// being revoked. Whichever side wins, no request may come out admitted with a
// context that is still live.
func TestHoldRacingRevocationNeverRunsOn(t *testing.T) {
	tokens := NewTokens()
	for range 200 {
		issued := mustIssue(t, tokens, testGrant())
		const requests = 8
		outcomes := make(chan context.Context, requests)

		var wg sync.WaitGroup
		start := make(chan struct{})
		for range requests {
			wg.Go(func() {
				<-start
				held, _, release, err := tokens.Hold(context.Background(), issued.AccessToken, testResource)
				if err != nil {
					outcomes <- nil
					return
				}
				// The release is deferred past the check below, as a request
				// that is still being served would hold it.
				t.Cleanup(release)
				outcomes <- held
			})
		}
		wg.Go(func() {
			<-start
			if err := tokens.RevokeGrant(issued.GrantID()); err != nil {
				t.Errorf("RevokeGrant: %v", err)
			}
		})
		close(start)
		wg.Wait()
		close(outcomes)

		for held := range outcomes {
			if held == nil {
				continue
			}
			if !errors.Is(context.Cause(held), ErrGrantRevoked) {
				t.Fatal("a request admitted during its grant's revocation is still running")
			}
		}
	}
}

// TestHoldEndsWhenItsTokenExpires holds one request on a token about to
// expire and another on the pair the same grant refreshed into. Expiry is the
// token's, so it ends the first and leaves the second, and its cause is not a
// revocation's.
func TestHoldEndsWhenItsTokenExpires(t *testing.T) {
	clock := newTestClock()
	tokens := NewTokens(WithClock(clock.Now))
	old := mustIssue(t, tokens, testGrant())

	clock.Advance(DefaultAccessTokenTTL - 50*time.Millisecond)
	expiring, _ := mustHold(t, tokens, old)
	redemption, err := tokens.Redeem(old.RefreshToken, testGrant().ClientID, nil)
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	fresh := mustIssue(t, tokens, redemption.Grant)
	if fresh.GrantID() != old.GrantID() {
		t.Fatal("the refreshed pair belongs to another grant")
	}
	lasting, _ := mustHold(t, tokens, fresh)

	select {
	case <-expiring.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the request is still running after its token's expiry")
	}
	if cause := context.Cause(expiring); !errors.Is(cause, ErrTokenExpired) || errors.Is(cause, ErrGrantRevoked) {
		t.Errorf("cause = %v, want ErrTokenExpired", cause)
	}
	if lasting.Err() != nil {
		t.Fatalf("the request on the fresh token ended with %v", context.Cause(lasting))
	}

	if err := tokens.RevokeGrant(fresh.GrantID()); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	if cause := context.Cause(lasting); !errors.Is(cause, ErrGrantRevoked) || errors.Is(cause, ErrTokenExpired) {
		t.Errorf("cause = %v, want ErrGrantRevoked", cause)
	}
}
