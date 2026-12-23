package auth

import (
	"errors"
	"testing"

	"hegel.dev/go/hegel"
)

// TestRecordedRotationsAreAlwaysCaughtOnReplay rotates several grants in any
// order against a small record and checks the store against a count kept by
// hand. A rotation is recorded exactly when its grant's share and the record
// both have room, and nothing any grant does afterwards, its own later
// rotations included, stops a recorded token's replay from revoking its grant
// and only its grant.
func TestRecordedRotationsAreAlwaysCaughtOnReplay(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		grants := hegel.Draw(ht, hegel.Integers(2, 4))
		perGrant := hegel.Draw(ht, hegel.Integers(1, 4))
		table := hegel.Draw(ht, hegel.Integers(1, 12))
		rotations := hegel.Draw(ht, hegel.Lists(hegel.Integers(0, grants-1)).MaxSize(48))

		tokens := NewTokens(withConsumedTableSize(table), withConsumedPerGrant(perGrant))
		client := testGrant().ClientID
		current := make([]Issued, grants)
		for i := range current {
			issued, err := tokens.Issue(testGrant())
			if err != nil {
				ht.Fatalf("Issue: %v", err)
			}
			current[i] = issued
		}

		type consumed struct {
			grant int
			token string
		}
		var recorded, unrecorded []consumed
		held := make([]int, grants)
		for _, g := range rotations {
			spent := current[g].RefreshToken
			redeemed, err := tokens.Redeem(spent, client, nil)
			if err != nil {
				ht.Fatalf("Redeem: %v", err)
			}
			room := held[g] < perGrant && len(recorded) < table
			if redeemed.Untracked == room {
				ht.Fatalf("grant holds %d of %d, record %d of %d: Untracked = %v", held[g], perGrant, len(recorded), table, redeemed.Untracked)
			}
			if room {
				held[g]++
				recorded = append(recorded, consumed{g, spent})
			} else {
				unrecorded = append(unrecorded, consumed{g, spent})
			}
			if current[g], err = tokens.Issue(redeemed.Grant); err != nil {
				ht.Fatalf("Issue: %v", err)
			}
		}

		verifies := func(g int) bool {
			_, err := tokens.Verify(t.Context(), current[g].AccessToken, testResource)
			return err == nil
		}
		for _, spent := range unrecorded {
			if _, err := tokens.Redeem(spent.token, client, nil); !errors.Is(err, ErrInvalidToken) || errors.Is(err, ErrRefreshTokenLeaked) {
				ht.Fatalf("replay of an unrecorded token = %v, want a plain ErrInvalidToken", err)
			}
		}
		if len(recorded) == 0 {
			return
		}
		replayed := recorded[hegel.Draw(ht, hegel.Integers(0, len(recorded)-1))]
		if _, err := tokens.Redeem(replayed.token, client, nil); !errors.Is(err, ErrRefreshTokenLeaked) {
			ht.Fatalf("replay of a recorded token = %v, want ErrRefreshTokenLeaked", err)
		}
		for g := range current {
			if got, want := verifies(g), g != replayed.grant; got != want {
				ht.Fatalf("grant %d verifies = %v after grant %d's token was replayed, want %v", g, got, replayed.grant, want)
			}
		}
	})
}
