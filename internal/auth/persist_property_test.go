package auth

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"hegel.dev/go/hegel"
)

// Whatever order grants are issued and revoked, passkeys enrolled, writes
// fail, and copies of the file are taken and put back in, a restart never
// revives a revoked grant, and it finds exactly the passkeys of the file it
// read.
func TestStateFileNeverRevivesAGrantOrInventsAPasskey(t *testing.T) {
	root := t.TempDir()
	cases := 0
	steps := hegel.SampledFrom([]string{"issue", "revoke", "enroll", "disk fills", "disk frees", "copy", "put back", "restart"})

	hegel.Test(t, func(ht *hegel.T) {
		cases++
		path := filepath.Join(root, strconv.Itoa(cases), "tokens.json")
		if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
			ht.Fatalf("mkdir: %v", err)
		}
		anchor := newTestAnchor()
		clock := newTestClock()
		diskFull := false
		start := func() *Tokens {
			tokens := NewTokens(WithClock(clock.Now), WithStateFile(path, anchor, func(error) {}))
			tokens.store.createTemp = func(dir, pattern string) (*os.File, error) {
				if diskFull {
					return nil, errors.New("disk full")
				}
				return os.CreateTemp(dir, pattern)
			}
			return tokens
		}
		tokens := start()

		var live, revoked []Issued
		// enrolled is each person's passkey in memory, and written is what
		// the file on disk holds.
		enrolled, written := map[string]string{}, map[string]string{}
		wrote := func() {
			if !diskFull {
				written = maps.Clone(enrolled)
			}
		}
		type fileCopy struct {
			raw      []byte
			passkeys map[string]string
		}
		var copies []fileCopy
		minted := 0

		for range hegel.Draw(ht, hegel.Integers(1, 24)) {
			switch step := hegel.Draw(ht, steps); step {
			case "issue":
				issued, err := tokens.Issue(testGrant())
				if err != nil {
					ht.Fatalf("Issue: %v", err)
				}
				live = append(live, issued)
				wrote()
			case "revoke":
				if len(live) == 0 {
					continue
				}
				i := hegel.Draw(ht, hegel.Integers(0, len(live)-1))
				if err := tokens.RevokeGrant(live[i].GrantID()); (err != nil) != diskFull {
					ht.Fatalf("RevokeGrant with the disk full = %v: %v", diskFull, err)
				}
				revoked = append(revoked, live[i])
				live = append(live[:i], live[i+1:]...)
				wrote()
			case "enroll":
				subject := hegel.Draw(ht, hegel.SampledFrom([]string{"alice", "bob", "carol"}))
				minted++
				id := fmt.Sprint("passkey-", minted)
				err := tokens.EnrollPasskey(subject, testPasskey(id, 0))
				if _, has := enrolled[subject]; has {
					if !errors.Is(err, ErrPasskeyEnrolled) {
						ht.Fatalf("EnrollPasskey(%s) beside %s = %v, want ErrPasskeyEnrolled", subject, enrolled[subject], err)
					}
					continue
				}
				if err != nil {
					ht.Fatalf("EnrollPasskey(%s): %v", subject, err)
				}
				enrolled[subject] = id
				wrote()
			case "disk fills":
				diskFull = true
			case "disk frees":
				diskFull = false
			case "copy":
				raw, err := os.ReadFile(path)
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					ht.Fatalf("read state file: %v", err)
				}
				copies = append(copies, fileCopy{raw: raw, passkeys: maps.Clone(written)})
			case "put back":
				if len(copies) == 0 {
					continue
				}
				old := hegel.Draw(ht, hegel.SampledFrom(copies))
				if old.raw == nil {
					if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
						ht.Fatalf("remove state file: %v", err)
					}
				} else if err := os.WriteFile(path, old.raw, 0o600); err != nil {
					ht.Fatalf("write state file: %v", err)
				}
				written = maps.Clone(old.passkeys)
			case "restart":
				tokens = start()
				enrolled = maps.Clone(written)
				for _, subject := range []string{"alice", "bob", "carol"} {
					got := ""
					if passkeys := tokens.Passkeys(subject); len(passkeys) == 1 {
						got = string(passkeys[0].ID)
					} else if len(passkeys) > 1 {
						ht.Fatalf("Passkeys(%s) after restart = %v", subject, passkeys)
					}
					if got != written[subject] {
						ht.Fatalf("Passkeys(%s) after restart = %q, want %q from the file", subject, got, written[subject])
					}
				}
			}
			for _, issued := range revoked {
				if _, err := tokens.Verify(ht.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
					ht.Fatalf("access token of a revoked grant: %v, want ErrInvalidToken", err)
				}
				if _, err := tokens.Refresh(issued.RefreshToken, testGrant().ClientID, nil); !errors.Is(err, ErrInvalidToken) {
					ht.Fatalf("refresh token of a revoked grant: %v, want ErrInvalidToken", err)
				}
			}
		}
	})
}
