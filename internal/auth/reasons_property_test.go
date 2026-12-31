package auth

import (
	"errors"
	"testing"
	"time"

	"hegel.dev/go/hegel"
)

// TestVerifyNamesTheCheckThatFailed ages, revokes, and presents tokens in any
// order and checks each answer against the grant's own history kept by hand. A
// token verifies exactly when nothing is wrong with it, and otherwise names
// what is: revocation first, since a refresh does not recover from it.
func TestVerifyNamesTheCheckThatFailed(t *testing.T) {
	type grant struct {
		issued  Issued
		expires time.Time
		revoked bool
	}
	hegel.Test(t, func(ht *hegel.T) {
		clock := newTestClock()
		tokens := NewTokens(WithClock(clock.Now))
		var grants []*grant
		for _, op := range hegel.Draw(ht, hegel.Lists(hegel.SampledFrom([]string{"issue", "age", "revoke", "present"})).MaxSize(40)) {
			if op == "issue" || len(grants) == 0 {
				issued, err := tokens.Issue(testGrant())
				if err != nil {
					ht.Fatalf("Issue: %v", err)
				}
				grants = append(grants, &grant{issued: issued, expires: clock.Now().Add(DefaultAccessTokenTTL)})
				continue
			}
			g := grants[hegel.Draw(ht, hegel.Integers(0, len(grants)-1))]
			switch op {
			case "age":
				clock.Advance(time.Duration(hegel.Draw(ht, hegel.Integers(1, 90))) * time.Minute)
			case "revoke":
				if err := tokens.RevokeGrant(g.issued.GrantID()); err != nil {
					ht.Fatalf("RevokeGrant: %v", err)
				}
				g.revoked = true
			case "present":
				resource := hegel.Draw(ht, hegel.SampledFrom([]string{testResource, testResource + "-other"}))
				var want error
				switch {
				case !clock.Now().Before(g.expires.Add(endedTokenMemory)):
					want = ErrUnknownToken
				case g.revoked:
					want = ErrGrantRevoked
				case !clock.Now().Before(g.expires):
					want = ErrTokenExpired
				case resource != testResource:
					want = ErrWrongResource
				}
				_, err := tokens.Verify(ht.Context(), g.issued.AccessToken, resource)
				if want == nil && err != nil || want != nil && (!errors.Is(err, want) || !errors.Is(err, ErrInvalidToken)) {
					ht.Fatalf("Verify = %v, want %v", err, want)
				}
			}
		}
	})
}
