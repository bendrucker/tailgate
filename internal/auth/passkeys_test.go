package auth

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func testPasskey(id string, count uint32) Passkey {
	return Passkey{ID: []byte(id), PublicKey: []byte("key-" + id), SignCount: count, BackupEligible: true}
}

// Only a person's first passkey enrolls without proof of an existing one, so
// a program on their device cannot add a key of its own beside theirs.
func TestEnrollPasskeyOnlyFirst(t *testing.T) {
	tokens := NewTokens()
	if got := tokens.Passkeys("alice"); len(got) != 0 {
		t.Fatalf("Passkeys before enrollment = %v", got)
	}
	if err := tokens.EnrollPasskey("alice", testPasskey("one", 1)); err != nil {
		t.Fatalf("EnrollPasskey: %v", err)
	}
	if err := tokens.EnrollPasskey("alice", testPasskey("two", 2)); !errors.Is(err, ErrPasskeyEnrolled) {
		t.Fatalf("second EnrollPasskey = %v, want ErrPasskeyEnrolled", err)
	}
	if err := tokens.EnrollPasskey("bob", testPasskey("three", 3)); err != nil {
		t.Fatalf("another person's EnrollPasskey: %v", err)
	}
	got := tokens.Passkeys("alice")
	if len(got) != 1 || string(got[0].ID) != "one" {
		t.Fatalf("Passkeys(alice) = %v, want only the first", got)
	}
}

func TestAddPasskey(t *testing.T) {
	full := func(tokens *Tokens) {
		for i := range maxPasskeysPerPerson {
			if err := tokens.AddPasskey("alice", testPasskey(fmt.Sprint("held-", i), 0), false); err != nil {
				t.Fatalf("AddPasskey: %v", err)
			}
		}
	}
	held := func(tokens *Tokens) {
		if err := tokens.AddPasskey("alice", testPasskey("one", 1), false); err != nil {
			t.Fatalf("AddPasskey: %v", err)
		}
	}
	for _, tc := range []struct {
		name    string
		setup   func(*Tokens)
		add     Passkey
		replace bool
		want    []string
		err     error
	}{
		{name: "first passkey", add: testPasskey("one", 1), want: []string{"one"}},
		{name: "beside a held passkey", setup: held, add: testPasskey("two", 2), want: []string{"one", "two"}},
		{name: "in place of held passkeys", setup: held, add: testPasskey("two", 2), replace: true, want: []string{"two"}},
		{name: "a passkey already held", setup: held, add: testPasskey("one", 5), want: []string{"one"}, err: ErrPasskeyDuplicate},
		{name: "past the per-person bound", setup: full, add: testPasskey("extra", 0), err: ErrPasskeysFull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tokens := NewTokens()
			if tc.setup != nil {
				tc.setup(tokens)
			}
			if err := tokens.AddPasskey("alice", tc.add, tc.replace); !errors.Is(err, tc.err) {
				t.Fatalf("AddPasskey = %v, want %v", err, tc.err)
			}
			if tc.want == nil {
				return
			}
			var got []string
			for _, p := range tokens.Passkeys("alice") {
				got = append(got, string(p.ID))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("Passkeys(alice) = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestUpdatePasskey(t *testing.T) {
	tokens := NewTokens()
	if err := tokens.EnrollPasskey("alice", testPasskey("one", 1)); err != nil {
		t.Fatalf("EnrollPasskey: %v", err)
	}
	if err := tokens.UpdatePasskey("alice", testPasskey("one", 2)); err != nil {
		t.Fatalf("UpdatePasskey: %v", err)
	}
	if got := tokens.Passkeys("alice")[0]; got.SignCount != 2 || string(got.PublicKey) != "key-one" {
		t.Errorf("passkey after update = %+v, want count 2 and the enrolled key", got)
	}
	for _, tc := range []struct{ subject, id string }{{"alice", "other"}, {"bob", "one"}} {
		if err := tokens.UpdatePasskey(tc.subject, testPasskey(tc.id, 0)); !errors.Is(err, ErrPasskeyUnknown) {
			t.Errorf("UpdatePasskey(%s, %s) = %v, want ErrPasskeyUnknown", tc.subject, tc.id, err)
		}
	}
	for _, count := range []uint32{2, 1} {
		if err := tokens.UpdatePasskey("alice", testPasskey("one", count)); !errors.Is(err, ErrPasskeyCounter) {
			t.Errorf("UpdatePasskey with counter %d after 2 = %v, want ErrPasskeyCounter", count, err)
		}
	}
	if got := tokens.Passkeys("alice")[0].SignCount; got != 2 {
		t.Errorf("counter after refused updates = %d, want 2", got)
	}
}

// A synced passkey reports zero on every signature, which says nothing about
// replay, so zero after zero is recorded.
func TestUpdatePasskeyZeroCounter(t *testing.T) {
	tokens := NewTokens()
	if err := tokens.EnrollPasskey("alice", testPasskey("one", 0)); err != nil {
		t.Fatalf("EnrollPasskey: %v", err)
	}
	for range 2 {
		if err := tokens.UpdatePasskey("alice", testPasskey("one", 0)); err != nil {
			t.Errorf("UpdatePasskey with a zero counter: %v", err)
		}
	}
}

// Passkeys share the state file with the grants, so they survive a restart
// and a planted one fails the file's MAC like any other record.
func TestPasskeysSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	before := stateTokens(t, path, clock, &log)
	if err := before.EnrollPasskey("alice", testPasskey("one", 1)); err != nil {
		t.Fatalf("EnrollPasskey: %v", err)
	}
	after := stateTokens(t, path, clock, &log)
	if len(log.errs) > 0 {
		t.Fatalf("state errors: %v", log.errs)
	}
	got := after.Passkeys("alice")
	if len(got) != 1 || string(got[0].ID) != "one" || string(got[0].PublicKey) != "key-one" || got[0].SignCount != 1 {
		t.Fatalf("Passkeys after restart = %v", got)
	}
	if err := after.EnrollPasskey("alice", testPasskey("two", 0)); !errors.Is(err, ErrPasskeyEnrolled) {
		t.Errorf("enrollment after restart = %v, want ErrPasskeyEnrolled", err)
	}
}

func TestPasskeyPlantedInStateFileRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	mustIssue(t, stateTokens(t, path, clock, &log), testGrant())

	rewriteTables(t, path, func(tables *stateFile) {
		tables.Passkeys = append(tables.Passkeys, passkeyRecord{Subject: "alice", ID: []byte("planted"), PublicKey: []byte("planted")})
	})

	after := stateTokens(t, path, clock, &log)
	if len(log.errs) != 1 || !strings.Contains(log.errs[0].Error(), "MAC") {
		t.Fatalf("errors = %v, want a MAC refusal", log.errs)
	}
	if got := after.Passkeys("alice"); len(got) != 0 {
		t.Errorf("planted passkey loaded: %v", got)
	}
}
